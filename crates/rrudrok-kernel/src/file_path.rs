//! Backing-file flag derivation and synthetic dentry names.
use anyhow::{ensure, Context, Result};
use rrudrok_core::linux::LinuxKernel;

/// Derive upstream `FMODE_BACKING` bit position from kernel `(major, minor, patch)` version
/// when `struct backing_file` exists in the kernel's ISF. Zero distro-specific release lists.
pub fn backing_flag(banner: &str) -> Option<u64> {
    let release = banner
        .strip_prefix("Linux version ")?
        .split_whitespace()
        .next()?;
    let numeric = release.split('-').next()?;
    let mut parts = numeric.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().unwrap_or("0").parse().ok()?;
    if major >= 7 || (major == 6 && (minor >= 14 || (minor == 12 && patch >= 105))) {
        Some(1 << 24)
    } else if major == 6 && minor >= 5 {
        Some(1 << 25)
    } else if major >= 4 {
        // Backported `struct backing_file` (when present in ISF) uses the original bit 25.
        Some(1 << 25)
    } else {
        None
    }
}

pub fn mapped_path_address(kernel: &LinuxKernel, file: u64) -> Result<(u64, &'static str)> {
    let normal = kernel
        .isf
        .field_offset("file", "f_path")
        .context("Missing file.f_path")?;
    if kernel.isf.type_size("backing_file").is_none() {
        return Ok((file + normal, "file.f_path"));
    }
    let mode_off = kernel
        .isf
        .field_offset("file", "f_mode")
        .context("Missing file.f_mode")?;
    let mode = kernel.layer.read_u32(file + mode_off)? as u64;
    let flag = kernel
        .isf
        .enums
        .values()
        .find_map(|e| e.constants.get("FMODE_BACKING").copied())
        .and_then(|v| u64::try_from(v).ok())
        .or_else(|| backing_flag(kernel.case.kernel_banner().unwrap_or("")));
    if flag.is_some_and(|f| f != 0 && mode & f != 0) {
        let embedded = kernel
            .isf
            .field_offset("backing_file", "file")
            .context("Missing backing_file.file")?;
        let user_path = kernel
            .isf
            .field_offset("backing_file", "user_path")
            .context("Missing backing_file.user_path")?;
        if let Some(base) = file.checked_sub(embedded) {
            let candidate = base + user_path;
            let dentry_off = kernel.isf.field_offset("path", "dentry").unwrap_or(8);
            let mnt_off = kernel.isf.field_offset("path", "mnt").unwrap_or(0);
            let mnt = kernel.layer.read_u64(candidate + mnt_off).unwrap_or(0);
            let dentry = kernel.layer.read_u64(candidate + dentry_off).unwrap_or(0);
            if mnt >= 0xffff_8000_0000_0000 && dentry >= 0xffff_8000_0000_0000 {
                return Ok((candidate, "backing_file.user_path"));
            }
        }
    }
    Ok((file + normal, "file.f_path"))
}

/// None means a normal pathname; Some(Err) prevents inventing a path for a callback.
pub fn special_dentry(
    kernel: &LinuxKernel,
    dentry: u64,
    mount: Option<u64>,
) -> Option<Result<String>> {
    let parent = kernel.isf.field_offset("dentry", "d_parent")?;
    if kernel.layer.read_u64(dentry + parent).ok()? != dentry {
        return None;
    }
    if let (Some(mnt), Some(root)) = (mount, kernel.isf.field_offset("vfsmount", "mnt_root")) {
        if kernel.layer.read_u64(mnt + root).ok() == Some(dentry) {
            return None;
        }
    }
    let ops = kernel
        .layer
        .read_u64(dentry + kernel.isf.field_offset("dentry", "d_op")?)
        .ok()?;
    if ops == 0 {
        return None;
    }
    let callback = kernel
        .layer
        .read_u64(ops + kernel.isf.field_offset("dentry_operations", "d_dname")?)
        .ok()?;
    if callback == 0 {
        return None;
    }
    Some((|| {
        if kernel.symbol_va("sockfs_dname") == Some(callback) {
            let (mode, number) = read_inode_mode_ino(kernel, dentry)?;
            return socket_label(mode, number);
        }
        if kernel.symbol_va("pipefs_dname") == Some(callback) {
            let (mode, number) = read_inode_mode_ino(kernel, dentry)?;
            return pipe_label(mode, number);
        }
        if kernel.symbol_va("anon_inodefs_dname") == Some(callback) {
            let value = read_dentry_name(kernel, dentry)?;
            return anon_inode_label(&value);
        }
        if kernel.symbol_va("ns_dname") == Some(callback) {
            let (_, number) = read_inode_mode_ino(kernel, dentry)?;
            ensure!(number > 0, "Invalid namespace inode");
            let ns_name = read_ns_ops_name(kernel, dentry);
            return Ok(match ns_name {
                Some(name) => format!("{name}:[{number}]"),
                None => format!("ns:[{number}]"),
            });
        }
        if kernel.symbol_va("dmabuffs_dname") == Some(callback) {
            let (_, number) = read_inode_mode_ino(kernel, dentry)?;
            ensure!(number > 0, "Invalid dmabuf inode");
            return match read_dentry_name(kernel, dentry) {
                Ok(name) if !name.is_empty() => Ok(format!("dmabuf:{name}:[{number}]")),
                _ => Ok(format!("dmabuf:[{number}]")),
            };
        }
        ensure!(
            kernel.symbol_va("simple_dname") == Some(callback),
            "Unsupported d_dname callback"
        );
        let value = read_dentry_name(kernel, dentry)?;
        Ok(format!("/{value} (deleted)"))
    })())
}

fn read_inode_mode_ino(kernel: &LinuxKernel, dentry: u64) -> Result<(u16, u64)> {
    let inode = kernel.layer.read_u64(
        dentry
            + kernel
                .isf
                .field_offset("dentry", "d_inode")
                .context("Missing d_inode")?,
    )?;
    ensure!(inode != 0, "Special dentry has no inode");
    let mode = kernel.layer.read_u16(
        inode
            + kernel
                .isf
                .field_offset("inode", "i_mode")
                .context("Missing i_mode")?,
    )?;
    let number = kernel.layer.read_u64(
        inode
            + kernel
                .isf
                .field_offset("inode", "i_ino")
                .context("Missing i_ino")?,
    )?;
    Ok((mode, number))
}

fn read_dentry_name(kernel: &LinuxKernel, dentry: u64) -> Result<String> {
    let name = kernel.layer.read_u64(
        dentry
            + kernel
                .isf
                .nested_offset("dentry", "d_name.name")
                .context("Missing d_name.name")?,
    )?;
    let length = kernel.layer.read_u32(
        dentry
            + kernel
                .isf
                .nested_offset("dentry", "d_name.len")
                .context("Missing d_name.len")?,
    )?;
    ensure!(
        (1..=4096).contains(&length),
        "Invalid synthetic name length"
    );
    let bytes = kernel.layer.read(name, length as usize)?;
    ensure!(!bytes.contains(&0), "Embedded NUL in synthetic name");
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_ns_ops_name(kernel: &LinuxKernel, dentry: u64) -> Option<String> {
    let fsdata = kernel
        .layer
        .read_u64(dentry + kernel.isf.field_offset("dentry", "d_fsdata")?)
        .ok()?;
    if fsdata < 0xffff_8000_0000_0000 {
        return None;
    }
    let name_ptr = kernel
        .layer
        .read_u64(fsdata + kernel.isf.field_offset("proc_ns_operations", "name")?)
        .ok()?;
    if name_ptr < 0xffff_8000_0000_0000 {
        return None;
    }
    let s = kernel.layer.read_cstring(name_ptr, 32).ok()?;
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).then_some(s)
}

fn socket_label(mode: u16, number: u64) -> Result<String> {
    ensure!(
        mode & 0o170000 == 0o140000 && number > 0,
        "Invalid socket inode"
    );
    Ok(format!("socket:[{number}]"))
}

fn pipe_label(mode: u16, number: u64) -> Result<String> {
    ensure!(
        mode & 0o170000 == 0o010000 && number > 0,
        "Invalid pipe inode"
    );
    Ok(format!("pipe:[{number}]"))
}

fn anon_inode_label(name: &str) -> Result<String> {
    ensure!(!name.is_empty(), "Empty anon_inode name");
    Ok(format!("anon_inode:{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backing_flag_uses_upstream_version_without_distro_table() {
        assert_eq!(
            backing_flag("Linux version 6.8.0-149-generic test"),
            Some(1 << 25)
        );
        assert_eq!(backing_flag("Linux version 6.12.104"), Some(1 << 25));
        assert_eq!(backing_flag("Linux version 6.12.105"), Some(1 << 24));
        assert_eq!(
            backing_flag("Linux version 6.14.0-1-generic"),
            Some(1 << 24)
        );
        assert_eq!(
            backing_flag("Linux version 7.0.0-42-generic"),
            Some(1 << 24)
        );
        assert_eq!(backing_flag("Linux version 3.10.0"), None);
        assert_eq!(
            (1u64 << 26) & backing_flag("Linux version 6.8.0-149-generic").unwrap(),
            0
        );
    }
    #[test]
    fn socket_names_require_socket_mode_and_nonzero_inode() {
        assert_eq!(socket_label(0o140777, 12345).unwrap(), "socket:[12345]");
        assert!(socket_label(0o100644, 12345).is_err());
        assert!(socket_label(0o140777, 0).is_err());
    }
    #[test]
    fn pipe_and_anon_inode_names_match_procfs_format() {
        assert_eq!(pipe_label(0o010600, 4242).unwrap(), "pipe:[4242]");
        assert!(pipe_label(0o100644, 4242).is_err());
        assert!(pipe_label(0o010600, 0).is_err());
        assert_eq!(
            anon_inode_label("[eventpoll]").unwrap(),
            "anon_inode:[eventpoll]"
        );
        assert_eq!(anon_inode_label("inotify").unwrap(), "anon_inode:inotify");
        assert!(anon_inode_label("").is_err());
    }
}
