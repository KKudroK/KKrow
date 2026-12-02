use reader::{BoundedReader, IsolationMemory, ReadFailure};
use rrudrok_kernel::isolation::reader;
struct Bytes;
impl IsolationMemory for Bytes {
    fn read_bytes(&self, address: u64, len: usize) -> Result<Vec<u8>, String> {
        if address == 16 && len == 4 {
            Ok(0u32.to_le_bytes().to_vec())
        } else {
            Err("missing page".into())
        }
    }
    fn field_offset(&self, _: &str, _: &str) -> Option<u64> {
        None
    }
    fn type_size(&self, _: &str) -> Option<u64> {
        None
    }
    fn symbol(&self, _: &str) -> Option<u64> {
        None
    }
}
#[test]
fn missing_page_is_not_zero_and_total_reads_are_bounded() {
    let mut r = BoundedReader::new(&Bytes, 2);
    assert_eq!(r.u32(16), Ok(0));
    assert!(matches!(r.u32(20), Err(ReadFailure::Unavailable(_))));
    assert_eq!(r.u32(16), Err(ReadFailure::BudgetExceeded));
    assert_eq!(r.reads, 2);
}
#[test]
fn missing_isf_field_does_not_read_arbitrary_offset() {
    let mut r = BoundedReader::new(&Bytes, 2);
    assert!(matches!(
        r.field_u32(16, "task_struct", "pid"),
        Err(ReadFailure::Unsupported(_))
    ));
    assert_eq!(r.reads, 0);
}
#[test]
fn anonymous_isf_uidmap_union_preserves_inline_and_external_layout() {
    use rrudrok_core::isf::{Isf, IsfField, IsfUserType};
    use std::collections::HashMap;
    let field = |offset, type_info| IsfField {
        offset,
        type_info,
        anonymous: false,
    };
    let user_type = |kind: &str, size, fields| IsfUserType {
        kind: kind.into(),
        size,
        fields,
    };
    let isf = Isf {
        symbols: HashMap::new(),
        sorted_symbols: vec![],
        base_types: HashMap::new(),
        enums: HashMap::new(),
        user_types: HashMap::from([
            (
                "uid_gid_map".into(),
                user_type(
                    "struct",
                    72,
                    HashMap::from([(
                        "unnamed_field_0".into(),
                        field(8, serde_json::json!({"kind":"union","name":"map_union"})),
                    )]),
                ),
            ),
            (
                "map_union".into(),
                user_type(
                    "union",
                    64,
                    HashMap::from([
                        (
                            "extent".into(),
                            field(
                                0,
                                serde_json::json!({"kind":"array","count":5,"subtype":{"kind":"struct","name":"uid_gid_extent"}}),
                            ),
                        ),
                        (
                            "unnamed_field_1".into(),
                            field(
                                0,
                                serde_json::json!({"kind":"struct","name":"map_external"}),
                            ),
                        ),
                    ]),
                ),
            ),
            (
                "map_external".into(),
                user_type(
                    "struct",
                    16,
                    HashMap::from([(
                        "forward".into(),
                        field(
                            0,
                            serde_json::json!({"kind":"pointer","subtype":{"kind":"struct","name":"uid_gid_extent"}}),
                        ),
                    )]),
                ),
            ),
            (
                "uid_gid_extent".into(),
                user_type("struct", 12, HashMap::new()),
            ),
        ]),
    };
    let (inline, field) = reader::isf_field(&isf, "uid_gid_map", "extent", 0).unwrap();
    let (external, _) = reader::isf_field(&isf, "uid_gid_map", "forward", 0).unwrap();
    assert_eq!(inline, 8);
    assert_eq!(isf.field_type_size(field), Some(60));
    assert_eq!(external, 8);
}
#[test]
fn nnp_profile_requires_atomic_flags_and_64bit_layout() {
    assert_eq!(
        reader::profile_constant(true, Some(8), "PFA_NO_NEW_PRIVS"),
        Some(0)
    );
    assert_eq!(
        reader::profile_constant(false, Some(8), "PFA_NO_NEW_PRIVS"),
        None
    );
    assert_eq!(
        reader::profile_constant(true, Some(4), "PFA_NO_NEW_PRIVS"),
        None
    );
    assert_eq!(
        reader::profile_constant(true, Some(8), "UNKNOWN_FLAG"),
        None
    );
}

#[test]
fn byte_budget_counts_failed_attempts_and_rejects_large_reads() {
    let mut r = BoundedReader::new(&Bytes, 100).with_byte_budget(8);
    assert!(r.u32(20).is_err());
    assert_eq!(r.u32(16), Ok(0));
    assert_eq!(r.u32(16), Err(ReadFailure::BudgetExceeded));
    assert_eq!(r.bytes_read, 8);
}
