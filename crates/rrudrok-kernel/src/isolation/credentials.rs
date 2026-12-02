use super::reader::{observe, BoundedReader, IsolationMemory, ReadFailure, ReadResult};
use rrudrok_core::isolation::{
    CapabilityState, CredentialState, IdMapExtent, IsolationOptions, Observed,
};

pub fn read_id_map<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    map: u64,
    max_extents: usize,
) -> ReadResult<Vec<IdMapExtent>> {
    let n = r.field_u32(map, "uid_gid_map", "nr_extents")? as usize;
    if n > max_extents {
        return Err(ReadFailure::BudgetExceeded);
    }
    if n == 0 {
        return Ok(vec![]);
    }
    let stride = r
        .memory
        .type_size("uid_gid_extent")
        .ok_or_else(|| ReadFailure::Unsupported("uid_gid_extent size".into()))?;
    if !(12..=128).contains(&stride) {
        return Err(ReadFailure::Unsupported(
            "unsupported uid_gid_extent layout".into(),
        ));
    }
    // Linux's in-memory lower_first is already a global kernel ID. Parent maps
    // must not be composed a second time.
    let inline_bytes = r
        .memory
        .field_size("uid_gid_map", "extent")
        .ok_or_else(|| ReadFailure::Unsupported("missing ISF inline extent array size".into()))?;
    if inline_bytes == 0 || inline_bytes % stride != 0 {
        return Err(ReadFailure::Unsupported(
            "invalid inline map capacity".into(),
        ));
    }
    let start = if n as u64 <= inline_bytes / stride {
        r.address(map, "uid_gid_map", "extent")?
    } else {
        r.ptr(map, "uid_gid_map", "forward")?
    };
    let mut out = Vec::new();
    for i in 0..n {
        let addr = start
            .checked_add(stride * i as u64)
            .ok_or_else(|| ReadFailure::Inconsistent("extent address overflow".into()))?;
        let e = IdMapExtent {
            first: r.field_u32(addr, "uid_gid_extent", "first")?,
            lower_first: r.field_u32(addr, "uid_gid_extent", "lower_first")?,
            count: r.field_u32(addr, "uid_gid_extent", "count")?,
        };
        if e.count == 0
            || u64::from(e.first) + u64::from(e.count) > 1u64 << 32
            || u64::from(e.lower_first) + u64::from(e.count) > 1u64 << 32
        {
            return Err(ReadFailure::Inconsistent(
                "invalid UID/GID map range".into(),
            ));
        }
        if out.iter().any(|p: &IdMapExtent| {
            let overlap = |a: u32, b: u32, c: u32, d: u32| {
                u64::from(a) < u64::from(c) + u64::from(d)
                    && u64::from(c) < u64::from(a) + u64::from(b)
            };
            overlap(e.first, e.count, p.first, p.count)
                || overlap(e.lower_first, e.count, p.lower_first, p.count)
        }) {
            return Err(ReadFailure::Inconsistent(
                "overlapping UID/GID map ranges".into(),
            ));
        }
        out.push(e);
    }
    Ok(out)
}
pub fn namespace_id(global: u32, map: &[IdMapExtent]) -> Option<u32> {
    map.iter().find_map(|e| {
        let delta = global.checked_sub(e.lower_first)?;
        if delta < e.count {
            e.first.checked_add(delta)
        } else {
            None
        }
    })
}

pub fn credentials<M: IsolationMemory + ?Sized>(
    r: &mut BoundedReader<'_, M>,
    task: u64,
    options: &IsolationOptions,
) -> CredentialState {
    let cred = observe(r, "task_struct", "cred", |r| {
        r.ptr(task, "task_struct", "cred")
    });
    let real_cred = observe(r, "task_struct", "real_cred", |r| {
        r.ptr(task, "task_struct", "real_cred")
    });
    let mut result = CredentialState {
        cred: cred.clone(),
        real_cred,
        ..CredentialState::default()
    };
    if cred
        .value
        .zip(result.real_cred.value)
        .is_some_and(|(a, b)| a != b)
    {
        result
            .reasons
            .push("current_cred_differs_from_real_cred".into())
    }
    let c = cred.value.unwrap_or(0);
    result.user_namespace = observe(r, "cred", "user_ns", |r| r.ptr(c, "cred", "user_ns"));
    let user = result.user_namespace.value.unwrap_or(0);
    result.parent_user_namespace = observe(r, "user_namespace", "parent", |r| {
        r.field_u64(user, "user_namespace", "parent")
    });
    macro_rules! ids {
        ($($field:ident),*) => {
            $(
                result.$field = observe(r, "cred", stringify!($field), |r| {
                    let a = r.address(c, "cred", stringify!($field))?;
                    let id_ty = r
                        .memory
                        .field_type_name("cred", stringify!($field))
                        .unwrap_or_else(|| {
                            if stringify!($field).contains("gid") {
                                "kgid_t"
                            } else {
                                "kuid_t"
                            }
                            .into()
                        });
                    r.field_u32(a, &id_ty, "val")
                });
            )*
        };
    }
    ids!(uid, euid, suid, fsuid, gid, egid, sgid, fsgid);
    result.uid_map = observe(r, "user_namespace", "uid_map", |r| {
        let a = r.address(user, "user_namespace", "uid_map")?;
        read_id_map(r, a, options.max_map_extents)
    });
    result.gid_map = observe(r, "user_namespace", "gid_map", |r| {
        let a = r.address(user, "user_namespace", "gid_map")?;
        read_id_map(r, a, options.max_map_extents)
    });
    for (name, value, map) in [
        ("uid", &result.uid, &result.uid_map),
        ("euid", &result.euid, &result.uid_map),
        ("suid", &result.suid, &result.uid_map),
        ("fsuid", &result.fsuid, &result.uid_map),
        ("gid", &result.gid, &result.gid_map),
        ("egid", &result.egid, &result.gid_map),
        ("sgid", &result.sgid, &result.gid_map),
        ("fsgid", &result.fsgid, &result.gid_map),
    ] {
        let mut translated = match (value.value, map.value.as_ref()) {
            (Some(id), Some(map)) => namespace_id(id, map)
                .map(Observed::observed)
                .unwrap_or_else(|| {
                    Observed::unavailable("kernel ID not mapped in this user namespace")
                }),
            _ => Observed::unavailable("kernel ID or namespace map unavailable"),
        };
        translated.evidence.extend(value.evidence.clone());
        translated.evidence.extend(map.evidence.clone());
        result.namespace_ids.insert(name.into(), translated);
    }
    let mut caps = CapabilityState {
        user_namespace: result.user_namespace.clone(),
        ..CapabilityState::default()
    };
    for (field, dst) in [
        ("cap_inheritable", &mut caps.inheritable),
        ("cap_permitted", &mut caps.permitted),
        ("cap_effective", &mut caps.effective),
        ("cap_bset", &mut caps.bounding),
        ("cap_ambient", &mut caps.ambient),
    ] {
        *dst = observe(r, "cred", field, |r| {
            let cap_size = r
                .memory
                .field_size("cred", field)
                .or_else(|| r.memory.type_size("kernel_cap_t"));
            if cap_size != Some(8) {
                return Err(ReadFailure::Unsupported(
                    "capability layout is not 64 bits".into(),
                ));
            }
            let a = r.address(c, "cred", field)?;
            if let Some(cap_ty) = r.memory.field_type_name("cred", field) {
                if let Some(val_off) = r.memory.field_offset(&cap_ty, "val") {
                    let val_addr = a
                        .checked_add(val_off)
                        .ok_or_else(|| ReadFailure::Inconsistent("address overflow".into()))?;
                    return r.u64(val_addr);
                }
            }
            r.u64(a)
        });
        if let Some(mask) = dst.value {
            caps.names.insert(
                if field == "cap_bset" {
                    "bounding"
                } else {
                    field.strip_prefix("cap_").unwrap_or(field)
                }
                .into(),
                capability_names(mask),
            );
        }
    }
    result.capabilities = caps;
    result.seccomp_mode = observe(r, "task_struct", "seccomp.mode", |r| {
        let a = r.address(task, "task_struct", "seccomp")?;
        let mode = r.field_u32(a, "seccomp", "mode")?;
        if mode > 2 {
            return Err(ReadFailure::Inconsistent("invalid seccomp mode".into()));
        }
        Ok(mode)
    });
    result.no_new_privs = observe(r, "task_struct", "atomic_flags.PFA_NO_NEW_PRIVS", |r| {
        let bit = r
            .memory
            .verified_constant("PFA_NO_NEW_PRIVS")
            .filter(|n| *n >= 0 && *n < 64)
            .ok_or_else(|| {
                ReadFailure::Unsupported("no verified PFA_NO_NEW_PRIVS enum/profile".into())
            })?;
        let flags = r.field_u64(task, "task_struct", "atomic_flags")?;
        Ok(flags & (1u64 << bit) != 0)
    });
    result
}
// Linux v6.8 stable UAPI capability numbers 0..40:
// https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/capability.h
// Unknown bits keep their raw masks and explicit bit names.
fn capability_names(mask: u64) -> Vec<String> {
    const NAMES: [&str; 41] = [
        "CHOWN",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "FOWNER",
        "FSETID",
        "KILL",
        "SETGID",
        "SETUID",
        "SETPCAP",
        "LINUX_IMMUTABLE",
        "NET_BIND_SERVICE",
        "NET_BROADCAST",
        "NET_ADMIN",
        "NET_RAW",
        "IPC_LOCK",
        "IPC_OWNER",
        "SYS_MODULE",
        "SYS_RAWIO",
        "SYS_CHROOT",
        "SYS_PTRACE",
        "SYS_PACCT",
        "SYS_ADMIN",
        "SYS_BOOT",
        "SYS_NICE",
        "SYS_RESOURCE",
        "SYS_TIME",
        "SYS_TTY_CONFIG",
        "MKNOD",
        "LEASE",
        "AUDIT_WRITE",
        "AUDIT_CONTROL",
        "SETFCAP",
        "MAC_OVERRIDE",
        "MAC_ADMIN",
        "SYSLOG",
        "WAKE_ALARM",
        "BLOCK_SUSPEND",
        "AUDIT_READ",
        "PERFMON",
        "BPF",
        "CHECKPOINT_RESTORE",
    ];
    (0..64)
        .filter(|bit| mask & (1u64 << bit) != 0)
        .map(|bit| {
            NAMES
                .get(bit)
                .map(|s| format!("CAP_{s}"))
                .unwrap_or_else(|| format!("UNKNOWN_CAP_BIT_{bit}"))
        })
        .collect()
}
