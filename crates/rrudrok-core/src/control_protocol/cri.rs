use super::{cri_types::*, decode_grpc_streams};
use crate::control_socket::*;
use prost::Message;
use serde::Serialize;
use serde_json::Value;
fn value<T: Message + Default + Serialize>(b: &[u8]) -> Result<Value, ()> {
    let m = T::decode(b).map_err(|_| ())?;
    serde_json::to_value(m).map_err(|_| ())
}
fn request(method: &str, b: &[u8]) -> Result<Value, ()> {
    match method {
        "ExecSync" => value::<ExecSyncRequest>(b),
        "Exec" => value::<ExecRequest>(b),
        "Attach" => value::<AttachRequest>(b),
        "PortForward" => value::<PortForwardRequest>(b),
        "StartContainer" | "RemoveContainer" => value::<ContainerIdRequest>(b),
        "StopContainer" => value::<StopContainerRequest>(b),
        "CreateContainer" => value::<CreateContainerRequest>(b),
        "RunPodSandbox" => value::<RunPodSandboxRequest>(b),
        "Version" => value::<VersionRequest>(b),
        "Status" => value::<StatusRequest>(b),
        "ListContainers" => value::<ListContainersRequest>(b),
        _ => Err(()),
    }
}
fn response(method: &str, b: &[u8]) -> Result<Value, ()> {
    match method {
        "ExecSync" => {
            let m = ExecSyncResponse::decode(b).map_err(|_| ())?;
            Ok(
                serde_json::json!({"stdout":String::from_utf8_lossy(&m.stdout),"stderr":String::from_utf8_lossy(&m.stderr),"stdout_bytes":m.stdout.len(),"stderr_bytes":m.stderr.len(),"exit_code":m.exit_code}),
            )
        }
        "Exec" | "Attach" | "PortForward" => value::<UrlResponse>(b),
        "StartContainer" | "StopContainer" | "RemoveContainer" => value::<Empty>(b),
        "CreateContainer" => value::<CreateContainerResponse>(b),
        "RunPodSandbox" => value::<RunPodSandboxResponse>(b),
        "Version" => value::<VersionResponse>(b),
        "Status" => value::<StatusResponse>(b),
        "ListContainers" => value::<ListContainersResponse>(b),
        _ => Err(()),
    }
}
/// Complete refers to this unary message pair, never to all activity on a socket.
pub fn decode_cri_calls(
    input: &ControlConnectionInput<'_>,
    options: &ControlSocketOptions,
) -> Vec<ControlCall> {
    decode_grpc_streams(input, options)
        .into_iter()
        .map(|stream| {
            let mut call = ControlCall {
                id: format!("{}:call:{}", input.connection.id, stream.stream_id),
                connection_id: input.connection.id.clone(),
                stream_id: stream.stream_id,
                method: stream.method.clone(),
                grpc_status: stream.grpc_status,
                reasons: stream.reasons,
                byte_coverage: stream.byte_coverage,
                evidence_ids: stream.evidence_ids,
                status: "partial".into(),
                ..Default::default()
            };
            if call.method.is_some() {
                call.facts.push("rpc_header_observed".into());
            }
            if call.grpc_status.is_some() {
                call.facts.push("rpc_status_observed".into());
            }
            let method = call
                .method
                .as_deref()
                .and_then(|m| m.strip_prefix("/runtime.v1.RuntimeService/"));
            let supported = method.is_some_and(|m| {
                [
                    "ExecSync",
                    "Exec",
                    "Attach",
                    "PortForward",
                    "StartContainer",
                    "StopContainer",
                    "RemoveContainer",
                    "CreateContainer",
                    "RunPodSandbox",
                    "Version",
                    "Status",
                    "ListContainers",
                ]
                .contains(&m)
            });
            if supported {
                let method = method.unwrap();
                if stream.request_messages.len() == 1 {
                    match request(method, &stream.request_messages[0]) {
                        Ok(v) => {
                            call.target_container_id = v
                                .get("container_id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(String::from);
                            call.request = Some(v);
                            call.facts.push("rpc_request_decoded".into());
                        }
                        Err(_) => call.reasons.push("malformed_protobuf".into()),
                    }
                }
                if stream.response_messages.len() == 1 {
                    match response(method, &stream.response_messages[0]) {
                        Ok(v) => {
                            if method == "ExecSync" {
                                call.exit_code =
                                    v.get("exit_code").and_then(Value::as_i64).map(|n| n as i32);
                                call.response_semantics = Some("command_exited".into());
                            } else if ["Exec", "Attach", "PortForward"].contains(&method) {
                                call.response_semantics =
                                    Some("streaming_endpoint_prepared".into());
                            } else {
                                call.response_semantics = Some("unary_response".into());
                            }
                            call.response = Some(v);
                            call.facts.push("rpc_response_decoded".into());
                        }
                        Err(_) => call.reasons.push("malformed_protobuf".into()),
                    }
                }
                if stream.request_messages.len() > 1 || stream.response_messages.len() > 1 {
                    call.reasons.push("unexpected_unary_message_count".into());
                }
                let response_ok =
                    call.response.is_some() || call.grpc_status.is_some_and(|s| s != 0);
                if call.request.is_some()
                    && response_ok
                    && stream.request_ended
                    && stream.response_ended
                    && call.grpc_status.is_some()
                    && call.reasons.is_empty()
                {
                    call.status = "complete".into();
                } else {
                    if call.request.is_none() {
                        call.reasons.push("request_unavailable".into());
                    }
                    if !response_ok || call.grpc_status.is_none() {
                        call.reasons.push("response_unavailable".into());
                    }
                }
            } else if call.method.is_some() {
                call.status = "unsupported".into();
                call.reasons.push("unsupported_method".into());
            } else {
                call.reasons.push("method_unknown".into());
            }
            if call.reasons.iter().any(|r| r == "unsupported_encoding") {
                call.status = "unsupported".into();
            }
            call.reasons.sort();
            call.reasons.dedup();
            call
        })
        .collect()
}
