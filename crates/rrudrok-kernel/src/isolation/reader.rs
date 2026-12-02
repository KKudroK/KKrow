//! ISF-directed reads shared by namespace, credentials and VFS recovery.
use rrudrok_core::linux::LinuxKernel;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    Unsupported(String),
    Unavailable(String),
    Inconsistent(String),
    BudgetExceeded,
}
pub type ReadResult<T> = Result<T, ReadFailure>;

/// Memory and layout originate from the same capture. Test fixtures implement this
/// trait with actual byte maps and explicit layouts, never reconstructed records.
pub trait IsolationMemory {
    fn read_bytes(&self, address: u64, len: usize) -> Result<Vec<u8>, String>;
    fn field_offset(&self, ty: &str, field: &str) -> Option<u64>;
    fn type_size(&self, ty: &str) -> Option<u64>;
    fn symbol(&self, name: &str) -> Option<u64>;
    fn field_size(&self, _ty: &str, _field: &str) -> Option<u64> {
        None
    }
    fn field_type_name(&self, _ty: &str, _field: &str) -> Option<String> {
        None
    }
    fn verified_constant(&self, name: &str) -> Option<i64> {
        self.enum_value(name)
    }
    fn input_id(&self) -> String {
        String::new()
    }
    fn enum_value(&self, _name: &str) -> Option<i64> {
        None
    }
}
impl IsolationMemory for LinuxKernel {
    fn read_bytes(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
        self.layer.read(address, len).map_err(|e| e.to_string())
    }
    fn field_offset(&self, ty: &str, field: &str) -> Option<u64> {
        isf_field(&self.isf, ty, field, 0).map(|(offset, _)| offset)
    }
    fn type_size(&self, ty: &str) -> Option<u64> {
        self.isf
            .user_types
            .get(ty)
            .map(|t| t.size)
            .or_else(|| self.isf.base_types.get(ty).map(|t| t.size))
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        self.symbol_va(name)
    }
    fn field_size(&self, ty: &str, field: &str) -> Option<u64> {
        isf_field(&self.isf, ty, field, 0).and_then(|(_, f)| self.isf.field_type_size(f))
    }
    fn field_type_name(&self, ty: &str, field: &str) -> Option<String> {
        isf_field(&self.isf, ty, field, 0)
            .and_then(|(_, f)| f.type_info.get("name")?.as_str().map(str::to_string))
    }
    fn verified_constant(&self, name: &str) -> Option<i64> {
        self.enum_value(name).or_else(|| {
            profile_constant(
                self.field_offset("task_struct", "atomic_flags").is_some(),
                self.type_size("long unsigned int"),
                name,
            )
        })
    }
    fn input_id(&self) -> String {
        self.case.manifest_sha256.clone()
    }
    fn enum_value(&self, name: &str) -> Option<i64> {
        self.isf
            .enums
            .values()
            .find_map(|e| e.constants.get(name))
            .and_then(|v| i64::try_from(*v).ok())
    }
}

pub struct BoundedReader<'a, M: IsolationMemory + ?Sized> {
    pub memory: &'a M,
    pub reads: usize,
    pub max_reads: usize,
    pub max_bytes: usize,
    pub bytes_read: usize,
    /// Exact virtual byte ranges attempted, including unavailable pages.
    pub evidence: Vec<(u64, usize)>,
}
impl<'a, M: IsolationMemory + ?Sized> BoundedReader<'a, M> {
    pub fn new(memory: &'a M, max_reads: usize) -> Self {
        Self {
            memory,
            reads: 0,
            max_reads,
            max_bytes: usize::MAX,
            bytes_read: 0,
            evidence: Vec::new(),
        }
    }
    pub fn with_byte_budget(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
    pub fn bytes(&mut self, address: u64, len: usize) -> ReadResult<Vec<u8>> {
        if self.reads >= self.max_reads
            || self
                .bytes_read
                .checked_add(len)
                .is_none_or(|n| n > self.max_bytes)
        {
            return Err(ReadFailure::BudgetExceeded);
        }
        if address == 0 || len == 0 || len > 65536 || address.checked_add(len as u64).is_none() {
            return Err(ReadFailure::Inconsistent("invalid byte range".into()));
        }
        self.reads += 1;
        self.bytes_read += len;
        self.evidence.push((address, len));
        let b = self
            .memory
            .read_bytes(address, len)
            .map_err(ReadFailure::Unavailable)?;
        if b.len() != len {
            return Err(ReadFailure::Unavailable("short memory read".into()));
        }
        Ok(b)
    }
    pub fn u32(&mut self, address: u64) -> ReadResult<u32> {
        Ok(u32::from_le_bytes(
            self.bytes(address, 4)?.try_into().unwrap(),
        ))
    }
    pub fn u64(&mut self, address: u64) -> ReadResult<u64> {
        Ok(u64::from_le_bytes(
            self.bytes(address, 8)?.try_into().unwrap(),
        ))
    }
    pub fn offset(&self, ty: &str, field: &str) -> ReadResult<u64> {
        self.memory
            .field_offset(ty, field)
            .ok_or_else(|| ReadFailure::Unsupported(format!("missing ISF {ty}.{field}")))
    }
    pub fn address(&self, base: u64, ty: &str, field: &str) -> ReadResult<u64> {
        if base == 0 {
            return Err(ReadFailure::Unavailable(format!("null {ty} object")));
        }
        base.checked_add(self.offset(ty, field)?)
            .ok_or_else(|| ReadFailure::Inconsistent("address overflow".into()))
    }
    pub fn field_u32(&mut self, base: u64, ty: &str, field: &str) -> ReadResult<u32> {
        let a = self.address(base, ty, field)?;
        self.u32(a)
    }
    pub fn field_u64(&mut self, base: u64, ty: &str, field: &str) -> ReadResult<u64> {
        let a = self.address(base, ty, field)?;
        self.u64(a)
    }
    pub fn ptr(&mut self, base: u64, ty: &str, field: &str) -> ReadResult<u64> {
        let p = self.field_u64(base, ty, field)?;
        if p == 0 {
            Err(ReadFailure::Unavailable(format!("null {ty}.{field}")))
        } else {
            Ok(p)
        }
    }
}

pub fn observe<M: IsolationMemory + ?Sized, T>(
    r: &mut BoundedReader<'_, M>,
    ty: &str,
    field: &str,
    f: impl FnOnce(&mut BoundedReader<'_, M>) -> ReadResult<T>,
) -> rrudrok_core::isolation::Observed<T> {
    use rrudrok_core::isolation::{KernelEvidenceRef, Observed};
    let start = r.evidence.len();
    let mut value = match f(r) {
        Ok(v) => Observed::observed(v),
        Err(ReadFailure::Unsupported(s)) => Observed::unsupported(s),
        Err(ReadFailure::Unavailable(s)) => Observed::unavailable(s),
        Err(ReadFailure::Inconsistent(s)) => Observed {
            state: "inconsistent".into(),
            reasons: vec![s],
            ..Observed::default()
        },
        Err(ReadFailure::BudgetExceeded) => Observed {
            state: "budget_exceeded".into(),
            reasons: vec!["total_read_budget".into()],
            ..Observed::default()
        },
    };
    value.evidence = r.evidence[start..]
        .iter()
        .map(|&(address, length)| KernelEvidenceRef {
            input_id: r.memory.input_id(),
            object_type: ty.into(),
            field: field.into(),
            address,
            length: length as u64,
            state: value.state.clone(),
            ..KernelEvidenceRef::default()
        })
        .collect();
    value
}

/// Resolve only explicit ISF fields and its anonymous struct/union members.
/// Never guess a union offset from a kernel release or similarly named type.
pub fn isf_field<'a>(
    isf: &'a rrudrok_core::isf::Isf,
    ty: &str,
    name: &str,
    depth: usize,
) -> Option<(u64, &'a rrudrok_core::isf::IsfField)> {
    if depth >= 8 {
        return None;
    }
    let t = isf.user_types.get(ty)?;
    if let Some(f) = t.fields.get(name) {
        return Some((f.offset, f));
    }
    let mut found = None;
    for (field_name, f) in &t.fields {
        if !field_name.starts_with("unnamed_field_") {
            continue;
        }
        let kind = f.type_info.get("kind")?.as_str()?;
        if kind != "union" && kind != "struct" {
            continue;
        }
        let subtype = f.type_info.get("name")?.as_str()?;
        if let Some((offset, inner)) = isf_field(isf, subtype, name, depth + 1) {
            if found.is_some() {
                return None;
            } // ambiguous layouts are unsupported
            found = Some((f.offset.checked_add(offset)?, inner));
        }
    }
    found
}

/// Linux `include/linux/sched.h` defines `PFA_NO_NEW_PRIVS = 0` in `task_struct.atomic_flags`
/// across 64-bit Linux kernels (>= 4.10) whenever `atomic_flags` is present in ISF.
pub fn profile_constant(
    has_atomic_flags: bool,
    unsigned_long_size: Option<u64>,
    name: &str,
) -> Option<i64> {
    if has_atomic_flags && unsigned_long_size == Some(8) && name == "PFA_NO_NEW_PRIVS" {
        Some(0)
    } else {
        None
    }
}
