//! Page-cache layout selection from the capture's ISF, including vendor backports.
use anyhow::{ensure, Context, Result};
use rrudrok_core::isf::Isf;

#[derive(Debug)]
pub struct PageLayout {
    pub kind: &'static str,
    pub page_size: u64,
    flags: u64,
    mapping: u64,
    index: u64,
    refcount: u64,
    head_bit: u32,
    count: Option<(u64, usize, &'static str)>,
    compound_head: Option<u64>,
    compound_order: Option<u64>,
}

impl PageLayout {
    pub fn new(isf: &Isf) -> Result<Self> {
        let page_size = isf.type_size("page").context("Missing struct page")?;
        ensure!(page_size == 64, "Unsupported struct page size {page_size}");
        let kind = if isf.type_size("folio").is_some() {
            "folio"
        } else {
            "page"
        };
        let field = |ty: &str, name: &str, widths: &[u64]| -> Result<(u64, usize)> {
            let f = isf
                .field(ty, name)
                .with_context(|| format!("Missing {ty}.{name}"))?;
            let width = isf.field_type_size(f).context("Unknown field width")?;
            ensure!(
                widths.contains(&width),
                "Unsupported {ty}.{name} width {width}"
            );
            ensure!(
                f.offset
                    .checked_add(width)
                    .is_some_and(|end| end <= isf.type_size(ty).unwrap_or(0)),
                "Field outside {ty}: {name}"
            );
            Ok((f.offset, width as usize))
        };
        let metadata = |name: &str, width| -> Result<u64> {
            let (off, _) = field(kind, name, &[width])?;
            ensure!(
                off + width <= page_size,
                "Metadata outside head page: {name}"
            );
            Ok(off)
        };
        let mut count = None;
        if kind == "folio" {
            for name in ["_nr_pages", "_folio_nr_pages"] {
                if isf.field(kind, name).is_some() {
                    let (off, width) = field(kind, name, &[4, 8])?;
                    count = Some((off, width, name));
                    break;
                }
            }
        }
        let head_bit = isf
            .enum_value("pageflags", "PG_head")
            .context("Missing pageflags.PG_head")?;
        ensure!((0..64).contains(&head_bit), "Invalid PG_head bit");
        Ok(Self {
            kind,
            page_size,
            flags: metadata("flags", 8)?,
            mapping: metadata("mapping", 8)?,
            index: metadata("index", 8)?,
            refcount: metadata("_refcount", 4)?,
            head_bit: head_bit as u32,
            count,
            compound_head: field("page", "compound_head", &[8]).ok().map(|v| v.0),
            compound_order: field("page", "compound_order", &[1]).ok().map(|v| v.0),
        })
    }

    pub fn page_count(
        &self,
        pointer: u64,
        large: bool,
        read: &impl Fn(u64, usize) -> Result<Vec<u8>>,
    ) -> Result<u64> {
        if !large {
            return Ok(1);
        }
        let number = |address, width| -> Result<u64> {
            let bytes = read(address, width)?;
            ensure!(bytes.len() == width, "Short page metadata read");
            let mut value = [0u8; 8];
            value[..width].copy_from_slice(&bytes);
            Ok(u64::from_le_bytes(value))
        };
        let pages = if self.kind == "folio" {
            let (off, width, _) = self.count.context("No reviewed folio page count field")?;
            number(
                pointer.checked_add(off).context("Folio address overflow")?,
                width,
            )?
        } else {
            let tail = pointer
                .checked_add(self.page_size)
                .context("Tail address overflow")?;
            let head = number(
                tail + self.compound_head.context("Missing page.compound_head")?,
                8,
            )?;
            ensure!(head == pointer | 1, "Compound tail does not refer to head");
            let order = number(
                tail + self.compound_order.context("Missing page.compound_order")?,
                1,
            )?;
            ensure!((1..=18).contains(&order), "Invalid compound page order");
            1 << order
        };
        ensure!(
            (2..=262144).contains(&pages) && pages.is_power_of_two(),
            "Invalid compound/folio page count {pages}"
        );
        Ok(pages)
    }

    pub fn validated_pages(
        &self,
        pointer: u64,
        mapping: u64,
        index: u64,
        read: &impl Fn(u64, usize) -> Result<Vec<u8>>,
    ) -> Result<u64> {
        let raw = read(pointer, self.page_size as usize)?;
        ensure!(
            raw.len() == self.page_size as usize,
            "Short page metadata read"
        );
        let u64_at =
            |off: u64| u64::from_le_bytes(raw[off as usize..off as usize + 8].try_into().unwrap());
        ensure!(u64_at(self.mapping) == mapping, "Page mapping mismatch");
        ensure!(u64_at(self.index) == index, "Page/XArray index mismatch");
        let refs = i32::from_le_bytes(
            raw[self.refcount as usize..self.refcount as usize + 4]
                .try_into()
                .unwrap(),
        );
        ensure!(refs > 0, "Non-positive page reference count");
        self.page_count(
            pointer,
            u64_at(self.flags) & (1 << self.head_bit) != 0,
            read,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrudrok_core::isf::{IsfBaseType, IsfEnum, IsfField, IsfUserType};
    use std::collections::HashMap;
    fn fixture(member: Option<(&str, u64, u64)>, legacy: bool) -> Isf {
        let mut isf = Isf {
            symbols: HashMap::new(),
            sorted_symbols: Vec::new(),
            user_types: HashMap::new(),
            base_types: HashMap::new(),
            enums: HashMap::new(),
        };
        for (name, size) in [("u64", 8), ("u32", 4), ("u8", 1)] {
            isf.base_types.insert(
                name.into(),
                IsfBaseType {
                    size,
                    signed: false,
                    kind: "int".into(),
                },
            );
        }
        let mut fields = HashMap::new();
        for (name, offset, ty) in [
            ("flags", 0, "u64"),
            ("mapping", 24, "u64"),
            ("index", 32, "u64"),
            ("_refcount", 52, "u32"),
            ("compound_head", 8, "u64"),
            ("compound_order", 17, "u8"),
        ] {
            fields.insert(
                name.into(),
                IsfField {
                    offset,
                    anonymous: false,
                    type_info: serde_json::json!({"kind":"base","name":ty}),
                },
            );
        }
        isf.user_types.insert(
            "page".into(),
            IsfUserType {
                kind: "struct".into(),
                size: 64,
                fields: fields.clone(),
            },
        );
        if !legacy {
            if let Some((name, offset, width)) = member {
                fields.insert(name.into(), IsfField { offset, anonymous: false, type_info: serde_json::json!({"kind":"base","name":if width==8 {"u64"} else {"u32"}}) });
            }
            isf.user_types.insert(
                "folio".into(),
                IsfUserType {
                    kind: "struct".into(),
                    size: 192,
                    fields,
                },
            );
        }
        isf.enums.insert(
            "pageflags".into(),
            IsfEnum {
                size: 4,
                constants: HashMap::from([("PG_head".into(), 6)]),
            },
        );
        isf
    }
    fn read(memory: &[u8], address: u64, n: usize) -> Result<Vec<u8>> {
        Ok(memory
            .get(address as usize..address as usize + n)
            .context("Metadata not captured")?
            .to_vec())
    }
    #[test]
    fn renamed_and_backported_folio_counts_use_exact_field_width_and_offset() {
        for (name, offset, width) in [
            ("_folio_nr_pages", 92, 4),
            ("_folio_nr_pages", 96, 4),
            ("_folio_nr_pages", 100, 4),
            ("_nr_pages", 120, 8),
        ] {
            let layout = PageLayout::new(&fixture(Some((name, offset, width)), false)).unwrap();
            let mut memory = vec![0u8; 1024];
            memory[256 + offset as usize..256 + offset as usize + width as usize]
                .copy_from_slice(&16u64.to_le_bytes()[..width as usize]);
            assert_eq!(
                layout
                    .page_count(256, true, &|a, n| read(&memory, a, n))
                    .unwrap(),
                16
            );
        }
    }
    #[test]
    fn legacy_order_is_read_from_first_tail_and_requires_matching_head() {
        let layout = PageLayout::new(&fixture(None, true)).unwrap();
        let mut memory = vec![0u8; 1024];
        memory[328..336].copy_from_slice(&257u64.to_le_bytes());
        memory[337] = 4;
        assert_eq!(
            layout
                .page_count(256, true, &|a, n| read(&memory, a, n))
                .unwrap(),
            16
        );
        memory[328..336].copy_from_slice(&513u64.to_le_bytes());
        assert!(layout
            .page_count(256, true, &|a, n| read(&memory, a, n))
            .is_err());
    }
    #[test]
    fn absent_invalid_or_uncollected_large_metadata_never_falls_back_to_one_page() {
        let layout = PageLayout::new(&fixture(None, false)).unwrap();
        assert_eq!(
            layout
                .page_count(9999, false, &|_, _| anyhow::bail!("Must not read"))
                .unwrap(),
            1
        );
        assert!(layout
            .page_count(9999, true, &|_, _| anyhow::bail!("Missing"))
            .is_err());
        let layout = PageLayout::new(&fixture(Some(("_nr_pages", 100, 4)), false)).unwrap();
        for pages in [0u32, 1, 3, 262145] {
            let mut memory = vec![0u8; 512];
            memory[356..360].copy_from_slice(&pages.to_le_bytes());
            assert!(layout
                .page_count(256, true, &|a, n| read(&memory, a, n))
                .is_err());
        }
        assert!(layout
            .page_count(512, true, &|a, n| read(&[], a, n))
            .is_err());
    }
    #[test]
    fn mapping_index_refcount_and_head_flag_are_validated() {
        let layout = PageLayout::new(&fixture(Some(("_nr_pages", 100, 4)), false)).unwrap();
        let mut memory = vec![0u8; 512];
        memory[280..288].copy_from_slice(&4096u64.to_le_bytes());
        memory[288..296].copy_from_slice(&8u64.to_le_bytes());
        memory[308..312].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            layout
                .validated_pages(256, 4096, 8, &|a, n| read(&memory, a, n))
                .unwrap(),
            1
        );
        assert!(layout
            .validated_pages(256, 8192, 8, &|a, n| read(&memory, a, n))
            .is_err());
        assert!(layout
            .validated_pages(256, 4096, 9, &|a, n| read(&memory, a, n))
            .is_err());
        memory[256..264].copy_from_slice(&(1u64 << 6).to_le_bytes());
        memory[356..360].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            layout
                .validated_pages(256, 4096, 8, &|a, n| read(&memory, a, n))
                .unwrap(),
            8
        );
        memory[308..312].copy_from_slice(&0u32.to_le_bytes());
        assert!(layout
            .validated_pages(256, 4096, 8, &|a, n| read(&memory, a, n))
            .is_err());
    }
}
