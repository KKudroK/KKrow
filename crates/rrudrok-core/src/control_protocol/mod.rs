//! Bounded offline HTTP/2 and CRI reconstruction from socket-attributed bytes.
mod http2;
pub use http2::decode_grpc_streams;

#[derive(Debug, Clone, Default)]
pub struct DecodedGrpcStream {
    pub byte_coverage: Vec<String>,
    pub stream_id: u32,
    pub method: Option<String>,
    pub request_messages: Vec<Vec<u8>>,
    pub response_messages: Vec<Vec<u8>>,
    pub grpc_status: Option<i32>,
    pub reasons: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub request_ended: bool,
    pub response_ended: bool,
}
mod cri;
mod cri_types;
pub use cri::decode_cri_calls;
