# ServiceAccount token API usage design

User approved the chat plan and result-focused output on 2026-11-16 and requested implementation, fresh local K8s PodDump/KernelDump experiments, execution commands/scenarios, and slides in existing Figma deck 08LcX8BsZybZ483YiBx6cr. No commit/push or merge.

## Contract
- Input: memory dumps only, matching ISF. No audit logs, live authentication/TokenReview, packet logs as analyzer input. Lab oracle is separate.
- Commands: show api-usage --pod namespace/pod --detail; --service-account namespace/name; --token ID; show pod namespace/pod --section api (16); inspect api:request:* and api:token:*.
- Human output centers on tokens, observed locations, request operation/target and linked response. Never print a Limits block. Unknown values stay unknown. JSON retains reasons/evidence; tokens masked in new human/JSON API views.
- Full SHA256 identifies exact complete token bytes. Same SA != same token. Decode bound/legacy JWT claims; signature not_verified, API target identity candidate unless independently verified. Bound pod claim != holder identity. Different holder UID is a finding, not proof of theft.
- Scope request/locations by capture/node/boot/process identity. Cross-node token equality is an explicit shared-content association only, never cross-snapshot call pairing. No substring token join, adjacent-memory request/response pairing, global HPACK state, timestamp inference or port-only API identification.
- Request observed does not prove send; response observed requires typed Response.Request pointer or validated protocol stream pairing. HTTP status separate from body completeness/exec completion.
- Generic raw bounded HTTP1/2 buffers and Go typed Request/Header/URL and Response.Request. Version support follows existing Go gates. Kernel TLS bytes are not plaintext; no arbitrary socket matching.
- Existing secret/session/request/control/host analysis semantics preserved. Old DB read-only unavailable for api-usage. Storage schema7; cluster scoped merge. Additive modules, no new dependencies unless essential.

## Interfaces
Core module api_usage exports TokenClaims, ApiEvidence, RequestArtifact, ResponseArtifact, ApiTarget; fingerprint(&str)->String; decode_token(&str)->Option<TokenClaims>; classify_target(method,url)->Option<ApiTarget>; parse_http1_requests(bytes,base)->Vec<RequestArtifact>; parse_http2_requests(bytes,base)->Vec<RequestArtifact>. Both parser functions bounded; missing capture/HPACK/request boundaries reported per artifact.
TokenClaims fields: issuer,subject,service_account,namespace,service_account_uid,bound_pod_name,bound_pod_uid all Option<String>; audiences Vec<String>; issued_at,not_before,expires_at Option<i64>; jwt_id Option<String>; raw_claims serde_json::Value.
ApiEvidence: input_id:String,address:u64,length:u64,kind:String.
RequestArtifact: request_address:Option<u64>,method:String,url:String,headers:BTreeMap<String,Vec<String>>,response:Option<ResponseArtifact>,source:String,evidence:Vec<ApiEvidence>,reasons:Vec<String>. Header match case insensitive, exactly one complete bearer value.
ResponseArtifact: address:Option<u64>,status:u16,headers:BTreeMap<String,Vec<String>>,kind:Option<String>,reason:Option<String>,body_complete:bool,evidence:Vec<ApiEvidence>.
ApiTarget: group,version,namespace,resource,name,subresource:Option<String>; operation:String; command:Vec<String>.
Runtime emits EvidenceRecordItem kind go_api_request with payload matching RequestArtifact JSON. Internal record may carry raw header; new api stored views mask it. Full Go strings must be read from validated memory, not existing preview.
Storage owns api records/views with holders and request links; token IDs api:token:<full sha256>, requests hash(scope/process/source/request address). Existing scanner JWT sightings supplement typed request headers and generic raw core scans. Keep token-only rows.

## Approaches
Reuse runtime objects + strict parsers (chosen) provides memory-only attribution with provenance. String proximity alone is insufficient. Audit integration excluded explicitly by user. TLS decryption is outside this design; typed plaintext state remains useful for HTTPS.
