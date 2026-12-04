//! Evidence carried by runtime control sockets. A holder is never a proven sender.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureScope {
    pub capture_id: String,
    pub node_name: String,
    pub boot_id: String,
}
impl CaptureScope {
    pub fn connection_id(&self, a: u64, b: Option<u64>) -> String {
        let digest =
            Sha256::digest(serde_json::to_vec(&(self, a, b)).expect("scope serialization"));
        format!("control:connection:{}", hex::encode(&digest[..16]))
    }
}
#[derive(Debug, Clone)]
pub struct ControlSocketOptions {
    pub endpoint_rules: Vec<String>,
    pub max_connection_bytes: usize,
    pub max_node_bytes: usize,
    pub max_queue_skbs: usize,
    pub max_frames: usize,
    pub max_streams: usize,
    pub max_message_bytes: usize,
    pub max_header_bytes: usize,
}
impl Default for ControlSocketOptions {
    fn default() -> Self {
        Self {
            // Empty means inspect all bound/connected AF_UNIX stream sockets within budget.
            endpoint_rules: Vec::new(),
            max_connection_bytes: 4 << 20,
            max_node_bytes: 64 << 20,
            max_queue_skbs: 64,
            max_frames: 16384,
            max_streams: 256,
            max_message_bytes: 1 << 20,
            max_header_bytes: 64 << 10,
        }
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnixName {
    pub kind: String,
    pub bytes: Vec<u8>,
}
impl UnixName {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let kind = if bytes.is_empty() {
            "unnamed"
        } else if bytes[0] == 0 {
            "abstract"
        } else {
            "pathname"
        };
        Self {
            kind: kind.into(),
            bytes,
        }
    }
    pub fn pathname(&self) -> Option<&[u8]> {
        (self.kind == "pathname").then(|| self.bytes.strip_suffix(&[0]).unwrap_or(&self.bytes))
    }
    pub fn display(&self) -> String {
        if self.kind == "unnamed" || self.kind == "unreadable" {
            return format!("<{}>", self.kind);
        }
        let mut s = String::new();
        for &b in self.pathname().unwrap_or(&self.bytes) {
            if (0x20..0x7f).contains(&b) && b != b'\\' {
                s.push(b as char);
            } else {
                s.push_str(&format!("\\x{b:02x}"));
            }
        }
        s
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnixEndpointRecord {
    pub socket: u64,
    pub peer: Option<u64>,
    pub socket_type: Option<u16>,
    pub state: Option<u8>,
    pub netns: Option<u64>,
    pub name: UnixName,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocketHolder {
    pub socket: u64,
    pub process_key: String,
    pub task_address: String,
    pub host_pid: i64,
    pub starttime_ticks: Option<u64>,
    pub fds: Vec<i64>,
    pub comm: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub container_id: Option<String>,
    pub caller_role: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlConnection {
    pub id: String,
    pub scope: CaptureScope,
    pub endpoints: Vec<UnixEndpointRecord>,
    pub holders: Vec<SocketHolder>,
    pub server_socket: Option<u64>,
    pub candidate_paths: Vec<String>,
    pub facts: Vec<String>,
    pub status: String,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceSpan {
    pub logical_offset: usize,
    pub length: usize,
    pub address: Option<u64>,
    pub kind: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    pub blob: Option<BlobReference>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlobReference {
    pub file: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlEvidenceChunk {
    pub input_id: String,
    pub id: String,
    pub connection_id: String,
    pub socket: u64,
    pub skb: u64,
    pub queue: String,
    pub ordinal: usize,
    pub original_length: usize,
    pub consumed_offset: Option<usize>,
    pub spans: Vec<SourceSpan>,
    pub status: String,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlCall {
    pub byte_coverage: Vec<String>,
    pub id: String,
    pub connection_id: String,
    pub stream_id: u32,
    pub method: Option<String>,
    pub request: Option<serde_json::Value>,
    pub response: Option<serde_json::Value>,
    pub grpc_status: Option<i32>,
    pub exit_code: Option<i32>,
    pub response_semantics: Option<String>,
    pub target_container_id: Option<String>,
    pub target_pod: Option<String>,
    pub cross_pod_target: Option<bool>,
    pub facts: Vec<String>,
    pub status: String,
    pub reasons: Vec<String>,
    pub evidence_ids: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlTrace {
    pub scope: CaptureScope,
    pub connections: Vec<ControlConnection>,
    pub evidence: Vec<ControlEvidenceChunk>,
    pub calls: Vec<ControlCall>,
    pub diagnostics: Vec<String>,
}
pub struct ControlConnectionInput<'a> {
    pub connection: &'a ControlConnection,
    pub evidence: &'a [ControlEvidenceChunk],
}
