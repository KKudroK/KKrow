use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsfSymbol {
    pub address: u64,
    pub type_info: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsfField {
    pub offset: u64,
    pub type_info: Value,
    pub anonymous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsfUserType {
    pub kind: String,
    pub size: u64,
    pub fields: HashMap<String, IsfField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsfBaseType {
    pub size: u64,
    pub signed: bool,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsfEnum {
    pub size: u64,
    pub constants: HashMap<String, i128>,
}

#[derive(Serialize, Deserialize)]
pub struct Isf {
    pub symbols: HashMap<String, IsfSymbol>,
    pub sorted_symbols: Vec<(u64, String)>,
    pub user_types: HashMap<String, IsfUserType>,
    pub base_types: HashMap<String, IsfBaseType>,
    pub enums: HashMap<String, IsfEnum>,
}

#[derive(Deserialize)]
struct RawIsf {
    #[serde(default)]
    symbols: HashMap<String, RawSymbol>,
    #[serde(default)]
    user_types: HashMap<String, RawUserType>,
    #[serde(default)]
    base_types: HashMap<String, RawBaseType>,
    #[serde(default)]
    enums: HashMap<String, RawEnum>,
}

#[derive(Deserialize)]
struct RawSymbol {
    address: u64,
    #[serde(rename = "type")]
    type_info: Option<Value>,
}

#[derive(Deserialize)]
struct RawUserType {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    fields: HashMap<String, RawField>,
}

#[derive(Deserialize)]
struct RawField {
    #[serde(default)]
    offset: u64,
    #[serde(rename = "type", default)]
    type_info: Value,
    #[serde(default)]
    anonymous: bool,
}

#[derive(Deserialize)]
struct RawBaseType {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    signed: bool,
    #[serde(default)]
    kind: String,
}

#[derive(Deserialize)]
struct RawEnum {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    constants: HashMap<String, i128>,
}

impl Isf {
    pub fn load(path: &Path) -> Result<Self> {
        let is_xz = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.ends_with(".xz"))
            .unwrap_or(false);
        let raw: RawIsf = if is_xz {
            let file = File::open(path)
                .with_context(|| format!("Failed to open compressed ISF: {}", path.display()))?;
            let mut reader = BufReader::with_capacity(512 * 1024, file);
            let mut decompressed = Vec::new();
            lzma_rs::xz_decompress(&mut reader, &mut decompressed)
                .with_context(|| format!("Failed to decompress XZ ISF: {}", path.display()))?;
            serde_json::from_reader(Cursor::new(decompressed))
                .with_context(|| format!("Failed to parse decompressed ISF: {}", path.display()))?
        } else {
            let file = File::open(path)
                .with_context(|| format!("Failed to open ISF: {}", path.display()))?;
            let reader = BufReader::with_capacity(1024 * 1024, file);
            serde_json::from_reader(reader)
                .with_context(|| format!("Failed to parse ISF: {}", path.display()))?
        };

        let symbols: HashMap<String, IsfSymbol> = raw
            .symbols
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    IsfSymbol {
                        address: v.address,
                        type_info: v.type_info,
                    },
                )
            })
            .collect();
        let mut sorted_symbols: Vec<(u64, String)> = symbols
            .iter()
            .filter(|(_, s)| s.address != 0)
            .map(|(k, s)| (s.address, k.clone()))
            .collect();
        sorted_symbols.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut user_types: HashMap<String, IsfUserType> = raw
            .user_types
            .into_iter()
            .map(|(k, v)| {
                let fields = v
                    .fields
                    .into_iter()
                    .map(|(fk, fv)| {
                        (
                            fk,
                            IsfField {
                                offset: fv.offset,
                                type_info: fv.type_info,
                                anonymous: fv.anonymous,
                            },
                        )
                    })
                    .collect();
                (
                    k,
                    IsfUserType {
                        kind: v.kind,
                        size: v.size,
                        fields,
                    },
                )
            })
            .collect();

        // DWARF and BTF generators use different anonymous-member spellings.
        let type_names: Vec<String> = user_types.keys().cloned().collect();
        for tname in type_names {
            let extra = collect_unnamed_fields(&user_types, &tname, 0, 0);
            if !extra.is_empty() {
                if let Some(ut) = user_types.get_mut(&tname) {
                    for (fname, field) in extra {
                        ut.fields.entry(fname).or_insert(field);
                    }
                }
            }
        }

        let base_types = raw
            .base_types
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    IsfBaseType {
                        size: v.size,
                        signed: v.signed,
                        kind: v.kind,
                    },
                )
            })
            .collect();

        let enums = raw
            .enums
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    IsfEnum {
                        size: v.size,
                        constants: v.constants,
                    },
                )
            })
            .collect();

        Ok(Self {
            symbols,
            sorted_symbols,
            user_types,
            base_types,
            enums,
        })
    }

    pub fn from_path_or_dir(path: &Path, kernel_banner: Option<&str>) -> Result<(Self, PathBuf)> {
        if path.is_file() {
            let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            return Ok((Self::load(&resolved)?, resolved));
        }
        if !path.is_dir() {
            bail!("ISF path does not exist: {}", path.display());
        }
        let release_token = kernel_banner.and_then(|b| {
            // Typical banner: "Linux version 7.0.0-1014-aws (...)" or "5.15.0-1055-aws"
            b.split_whitespace()
                .find(|tok| {
                    tok.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                        && tok.contains('.')
                        && tok.contains('-')
                })
                .map(|s| s.to_string())
        });
        let mut candidates: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("Cannot list ISF directory: {}", path.display()))?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| {
                            n.ends_with(".isf.json")
                                || n.ends_with(".isf.json.xz")
                                || n.ends_with(".json.xz")
                                || n.ends_with(".json")
                        })
                        .unwrap_or(false)
            })
            .collect();
        candidates.sort();
        if candidates.is_empty() {
            bail!("No ISF files found in {}", path.display());
        }
        if let Some(rel) = &release_token {
            // Prefer exact release match, and uncompressed .isf.json before .xz
            let matching: Vec<PathBuf> = candidates
                .iter()
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.contains(rel.as_str()))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            if !matching.is_empty() {
                if let Some(plain) = matching.iter().find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| !n.ends_with(".xz"))
                        .unwrap_or(false)
                }) {
                    return Ok((Self::load(plain)?, plain.clone()));
                }
                let picked = matching[0].clone();
                return Ok((Self::load(&picked)?, picked));
            }
        }
        if candidates.len() == 1 {
            let picked = candidates.remove(0);
            return Ok((Self::load(&picked)?, picked));
        }
        bail!(
            "Could not uniquely match ISF for kernel banner {:?} inside {}",
            release_token,
            path.display()
        );
    }

    #[inline]
    pub fn symbol_addr(&self, name: &str) -> Option<u64> {
        self.symbols.get(name).map(|s| s.address)
    }

    pub fn resolve_address(&self, static_addr: u64, max_offset: u64) -> Option<(String, u64)> {
        if self.sorted_symbols.is_empty() {
            return None;
        }
        let idx = self
            .sorted_symbols
            .partition_point(|(a, _)| *a <= static_addr);
        if idx == 0 {
            return None;
        }
        let (sym_addr, ref name) = self.sorted_symbols[idx - 1];
        let delta = static_addr.saturating_sub(sym_addr);
        if delta <= max_offset {
            Some((name.clone(), delta))
        } else {
            None
        }
    }

    #[inline]
    pub fn type_size(&self, name: &str) -> Option<u64> {
        self.user_types.get(name).map(|t| t.size)
    }

    #[inline]
    pub fn field_offset(&self, type_name: &str, field_name: &str) -> Option<u64> {
        self.user_types
            .get(type_name)
            .and_then(|t| t.fields.get(field_name))
            .map(|f| f.offset)
    }

    #[inline]
    pub fn field(&self, type_name: &str, field_name: &str) -> Option<&IsfField> {
        self.user_types
            .get(type_name)
            .and_then(|t| t.fields.get(field_name))
    }

    pub fn nested_field<'a>(
        &'a self,
        mut type_name: &'a str,
        path: &str,
    ) -> Option<(u64, &'a IsfField)> {
        let mut total_off = 0u64;
        let parts: Vec<&str> = path.split('.').collect();
        for (idx, part) in parts.iter().enumerate() {
            let f = self.field(type_name, part)?;
            total_off += f.offset;
            if idx + 1 == parts.len() {
                return Some((total_off, f));
            }
            type_name = f.type_info.get("name").and_then(|v| v.as_str())?;
        }
        None
    }

    #[inline]
    pub fn nested_offset(&self, type_name: &str, path: &str) -> Option<u64> {
        self.nested_field(type_name, path).map(|(off, _)| off)
    }

    pub fn enum_value(&self, enum_name: &str, const_name: &str) -> Option<i64> {
        self.enums
            .get(enum_name)
            .and_then(|e| e.constants.get(const_name).copied())
            .and_then(|value| i64::try_from(value).ok())
    }

    pub fn bitfield_info(&self, type_name: &str, field_name: &str) -> Option<(u64, u32, u32)> {
        let f = self.field(type_name, field_name)?;
        if f.type_info.get("kind").and_then(|v| v.as_str()) == Some("bitfield") {
            let pos = f.type_info.get("bit_position").and_then(|v| v.as_u64())? as u32;
            let len = f.type_info.get("bit_length").and_then(|v| v.as_u64())? as u32;
            Some((f.offset, pos, len))
        } else {
            None
        }
    }

    pub fn field_type_size(&self, field: &IsfField) -> Option<u64> {
        let kind = field.type_info.get("kind").and_then(|v| v.as_str())?;
        match kind {
            "pointer" => Some(8),
            "base" => {
                let name = field.type_info.get("name").and_then(|v| v.as_str())?;
                self.base_types.get(name).map(|b| b.size)
            }
            "struct" | "union" => {
                let name = field.type_info.get("name").and_then(|v| v.as_str())?;
                self.user_types.get(name).map(|t| t.size)
            }
            "enum" => {
                let name = field.type_info.get("name").and_then(|v| v.as_str())?;
                self.enums.get(name).map(|e| e.size)
            }
            "array" => {
                let count = field.type_info.get("count").and_then(|v| v.as_u64())?;
                let sub = field.type_info.get("subtype")?;
                let sub_size = self.value_type_size(sub)?;
                Some(count * sub_size)
            }
            _ => None,
        }
    }

    pub fn value_type_size(&self, v: &Value) -> Option<u64> {
        let kind = v.get("kind").and_then(|k| k.as_str())?;
        match kind {
            "pointer" => Some(8),
            "base" => {
                let name = v.get("name").and_then(|n| n.as_str())?;
                self.base_types.get(name).map(|b| b.size)
            }
            "struct" | "union" => {
                let name = v.get("name").and_then(|n| n.as_str())?;
                self.user_types.get(name).map(|t| t.size)
            }
            "enum" => {
                let name = v.get("name").and_then(|n| n.as_str())?;
                self.enums.get(name).map(|e| e.size)
            }
            _ => None,
        }
    }
}

fn collect_unnamed_fields(
    user_types: &HashMap<String, IsfUserType>,
    type_name: &str,
    base_offset: u64,
    depth: usize,
) -> Vec<(String, IsfField)> {
    if depth > 16 {
        return Vec::new();
    }
    let Some(ut) = user_types.get(type_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (fname, f) in &ut.fields {
        if f.anonymous
            || fname.starts_with("unnamed_field_")
            || fname.starts_with("unnamed_member_")
        {
            if let Some(sub_name) = f.type_info.get("name").and_then(|v| v.as_str()) {
                if let Some(sub_ut) = user_types.get(sub_name) {
                    for (sfname, sf) in &sub_ut.fields {
                        if !sf.anonymous
                            && !sfname.starts_with("unnamed_field_")
                            && !sfname.starts_with("unnamed_member_")
                        {
                            out.push((
                                sfname.clone(),
                                IsfField {
                                    offset: base_offset + f.offset + sf.offset,
                                    type_info: sf.type_info.clone(),
                                    anonymous: false,
                                },
                            ));
                        }
                    }
                    out.extend(collect_unnamed_fields(
                        user_types,
                        sub_name,
                        base_offset + f.offset,
                        depth + 1,
                    ));
                }
            }
        }
    }
    out
}
