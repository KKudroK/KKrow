//! Capture-scoped kernel observations. Sharing, mapping and FD possession are
//! independent facts; none establishes successful access or container escape.
use crate::control_socket::CaptureScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelEvidenceRef {
    pub input_id: String,
    pub object_type: String,
    pub field: String,
    pub address: u64,
    pub length: u64,
    pub physical_address: Option<u64>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observed<T> {
    pub value: Option<T>,
    pub state: String,
    pub reasons: Vec<String>,
    pub evidence: Vec<KernelEvidenceRef>,
}
impl<T> Default for Observed<T> {
    fn default() -> Self {
        Self {
            value: None,
            state: "unknown".into(),
            reasons: vec![],
            evidence: vec![],
        }
    }
}
impl<T> Observed<T> {
    #[allow(clippy::self_named_constructors)]
    pub fn observed(value: T) -> Self {
        Self {
            value: Some(value),
            state: "observed".into(),
            ..Self::default()
        }
    }
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            state: "unavailable".into(),
            reasons: vec![reason.into()],
            ..Self::default()
        }
    }
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            state: "unsupported".into(),
            reasons: vec![reason.into()],
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationOptions {
    pub max_tasks: usize,
    pub max_threads_per_process: usize,
    pub max_mounts_per_namespace: usize,
    pub max_mounts: usize,
    pub max_path_depth: usize,
    pub max_namespace_depth: usize,
    pub max_map_extents: usize,
    pub max_fds_per_table: usize,
    pub max_files: usize,
    pub max_read_bytes: usize,
}
impl Default for IsolationOptions {
    fn default() -> Self {
        Self {
            max_tasks: 65_536,
            max_threads_per_process: 4_096,
            max_mounts_per_namespace: 8_192,
            max_mounts: 65_536,
            max_path_depth: 256,
            max_namespace_depth: 32,
            max_map_extents: 512,
            max_fds_per_table: 4_096,
            max_files: 65_536,
            max_read_bytes: 64 << 20,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceIdentity {
    pub address: u64,
    pub inum: Option<u64>,
    pub owner_userns: Option<u64>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathIdentity {
    pub mnt: u64,
    pub dentry: u64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostReference {
    pub scope: CaptureScope,
    pub namespaces: BTreeMap<String, Observed<NamespaceIdentity>>,
    pub root: Observed<PathIdentity>,
    pub source_task: Observed<u64>,
    pub provenance: Vec<String>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdMapExtent {
    pub first: u32,
    pub lower_first: u32,
    pub count: u32,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityState {
    pub inheritable: Observed<u64>,
    pub permitted: Observed<u64>,
    pub effective: Observed<u64>,
    pub bounding: Observed<u64>,
    pub ambient: Observed<u64>,
    pub names: BTreeMap<String, Vec<String>>,
    pub user_namespace: Observed<u64>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialState {
    pub cred: Observed<u64>,
    pub real_cred: Observed<u64>,
    pub user_namespace: Observed<u64>,
    pub parent_user_namespace: Observed<u64>,
    pub uid: Observed<u32>,
    pub euid: Observed<u32>,
    pub suid: Observed<u32>,
    pub fsuid: Observed<u32>,
    pub gid: Observed<u32>,
    pub egid: Observed<u32>,
    pub sgid: Observed<u32>,
    pub fsgid: Observed<u32>,
    pub namespace_ids: BTreeMap<String, Observed<u32>>,
    pub uid_map: Observed<Vec<IdMapExtent>>,
    pub gid_map: Observed<Vec<IdMapExtent>>,
    pub capabilities: CapabilityState,
    pub seccomp_mode: Observed<u32>,
    pub no_new_privs: Observed<bool>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NamespaceComparison {
    pub namespace: String,
    pub state: String,
    pub host: Observed<NamespaceIdentity>,
    pub task: Observed<NamespaceIdentity>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskIsolationRecord {
    pub id: String,
    pub scope: CaptureScope,
    pub task_address: u64,
    pub host_tid: i64,
    pub host_tgid: i64,
    pub starttime: Observed<u64>,
    pub process_key: String,
    pub comm: String,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub namespaces: BTreeMap<String, Observed<NamespaceIdentity>>,
    pub comparisons: Vec<NamespaceComparison>,
    pub credentials: CredentialState,
    pub fs: Observed<u64>,
    pub files: Observed<u64>,
    pub root: Observed<PathIdentity>,
    pub cwd: Observed<PathIdentity>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MountRecord {
    pub id: String,
    pub scope: CaptureScope,
    pub namespace_address: u64,
    pub mount_address: u64,
    pub vfsmount: u64,
    pub root_dentry: Observed<u64>,
    pub superblock: Observed<u64>,
    pub parent: Observed<u64>,
    pub mountpoint: Observed<u64>,
    pub flags: Observed<u64>,
    pub superblock_flags: Observed<u64>,
    pub container_path: Observed<String>,
    pub host_paths: Vec<String>,
    pub propagation: BTreeMap<String, Observed<u64>>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostAccessRecord {
    pub id: String,
    pub scope: CaptureScope,
    pub task_id: String,
    pub resource_kind: String,
    pub container_path: Observed<String>,
    pub host_paths: Vec<String>,
    pub mount_address: Option<u64>,
    pub mount_flags: Observed<u64>,
    pub superblock_flags: Observed<u64>,
    pub fd: Option<i64>,
    pub file: Option<u64>,
    pub sk: Option<u64>,
    #[serde(default)]
    pub socket_attachment: Observed<u64>,
    pub inode: Option<u64>,
    pub fd_mode: Observed<u64>,
    pub fd_flags: Observed<u64>,
    pub path: Observed<PathIdentity>,
    pub filesystem: Observed<String>,
    pub inode_mode: Observed<u32>,
    pub device_major: Observed<u32>,
    pub device_minor: Observed<u32>,
    pub namespace_target: Observed<NamespaceIdentity>,
    pub namespace_kind: Observed<String>,
    pub facts: Vec<String>,
    pub reasons: Vec<String>,
    pub control_connection_ids: Vec<String>,
    pub control_call_ids: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationSnapshot {
    #[serde(default)]
    pub requested_host_pids: Vec<i64>,
    pub scope: CaptureScope,
    pub host: HostReference,
    pub tasks: Vec<TaskIsolationRecord>,
    pub mounts: Vec<MountRecord>,
    pub accesses: Vec<HostAccessRecord>,
    pub diagnostics: Vec<String>,
    pub stats: BTreeMap<String, u64>,
    pub feature_status: String,
    pub access_status: String,
}

/// Option encoding preserves the distinction between unread starttime and zero.
pub fn task_id(
    scope: &CaptureScope,
    task_address: u64,
    host_tid: i64,
    starttime: Option<u64>,
) -> String {
    scoped_id(
        "isolation:task",
        scope,
        &(task_address, host_tid, starttime),
    )
}
pub fn scoped_id<T: Serialize>(kind: &str, scope: &CaptureScope, identity: &T) -> String {
    let digest = Sha256::digest(
        serde_json::to_vec(&(scope, identity)).expect("isolation identity serialization"),
    );
    format!("{kind}:{}", hex::encode(&digest[..16]))
}

/// Only fully observed, nonzero objects in the same scope are comparable.
/// Equal inode numbers alone do not establish namespace object identity.
pub fn compare_namespaces(
    host: &HostReference,
    task: &TaskIsolationRecord,
) -> Vec<NamespaceComparison> {
    let kinds: BTreeSet<_> = host
        .namespaces
        .keys()
        .chain(task.namespaces.keys())
        .filter(|kind| {
            matches!(
                kind.as_str(),
                "pid" | "mount" | "network" | "user" | "ipc" | "uts"
            )
        })
        .cloned()
        .collect();
    kinds
        .into_iter()
        .map(|namespace| {
            let h = host.namespaces.get(&namespace).cloned().unwrap_or_default();
            let t = task.namespaces.get(&namespace).cloned().unwrap_or_default();
            let mut result = NamespaceComparison {
                namespace,
                state: "unknown".into(),
                host: h,
                task: t,
                reasons: vec![],
            };
            if host.scope != task.scope {
                result.reasons.push("capture_scope_mismatch".into());
            } else if result.host.state != "observed" || result.task.state != "observed" {
                result.reasons.push("namespace_not_fully_observed".into());
            } else if let (Some(h), Some(t)) = (&result.host.value, &result.task.value) {
                if h.address == 0 || t.address == 0 {
                    result.reasons.push("null_namespace_object".into());
                } else if h.address == t.address && h.inum.zip(t.inum).is_some_and(|(h, t)| h != t)
                {
                    result
                        .reasons
                        .push("namespace_identity_inconsistent".into());
                } else {
                    result.state = if h.address == t.address {
                        "host_shared"
                    } else {
                        "distinct"
                    }
                    .into();
                }
            } else {
                result.reasons.push("namespace_object_missing".into());
            }
            result
        })
        .collect()
}
