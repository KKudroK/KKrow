# 컨테이너 런타임 제어 소켓 사용 추적 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 수집된 메모리에서 Pod 프로세스와 컨테이너 런타임 제어 소켓의 연결, 남아 있는 CRI 요청, 대응 응답을 근거와 한계까지 함께 조회한다.

**Architecture:** 기존 프로세스·FD·UNIX 소켓 복원을 재사용하고, 연결 식별과 프로토콜 해석을 분리한다. 커널 계층은 주소·소유자·바이트·누락 구간을 복원하고, 순수 파서는 HTTP/2·gRPC·CRI를 해석하며, 저장 계층이 Pod 및 대상 컨테이너와 연결한다. 먼저 연결 조회 MVP를 제공하고 이후 제한된 CRI v1 해석을 추가한다.

**Tech Stack:** Rust 2021, 기존 MSRV 1.85, ISF, rusqlite, serde, sha2, 기존 JSONL/BinPack. 프로토콜 단계에 prost 0.14.6 및 httlib-hpack 0.1.3을 제안하며 실제 도입 시 MSRV와 예산 제한 동작을 검증하고 Cargo.lock에 고정한다.

**Spec:** 이 문서의 Requirements, Evidence Contract, Interfaces가 함께 제공되는 설계 초안이다. 별도의 승인된 설계나 구현 완료를 의미하지 않는다.

**Execution update:** 후속 사용자 지시로 구현·로컬 K3s 수집 검증·Figma Slides 7장 구성을 완료했다. 전체 테스트 77개, Clippy, MSRV 확인 및 최종 덤프 재분석을 통과했다. commit/push는 수행하지 않았다. 구현 및 실제 검증 범위는 `docs/CONTROL_SOCKETS.md`와 `outputs/control-socket-lab/verification.json`을 참조한다. 아래 원래 Status와 체크리스트는 계획 작성 당시의 범위이며 최종 실행 기록은 `.superpowers/sdd/2026-11-15-runtime-control-socket-tracing/progress.md`에 있다.

**Original status:** 2026-11-15 계획 초안. 사용자가 요청한 범위는 계획 정리이며, 아래 API·스키마·CLI 이름과 지원 순서는 권고안이다. 제품 코드 변경, 실험 환경 생성, 커밋·푸시는 이번 작업에 포함하지 않는다.

## Global Constraints

- 입력은 기존 KernelDump와 일치하는 ISF를 기본으로 한다. Kubernetes API나 실행 중인 런타임 소켓에 연결하지 않는다.
- 기본 분석에 Pod spec·RBAC·감사 로그를 새 필수 입력으로 추가하지 않는다.
- 원본 덤프와 기존 결과 DB는 읽기 전용으로 유지한다. 기존 DB의 새 기능 조회는 unavailable로 처리한다.
- Rust 2021 / MSRV 1.85 및 기존 Windows·Linux·macOS 분석기 실행 경로를 유지한다. Linux 수집 검증은 별도로 수행한다.
- 누락·잘림·지원하지 않는 구조는 명시한다. 없는 바이트를 0으로 채우거나 떨어진 조각을 연속 데이터로 합치지 않는다.
- 주소 식별자는 capture ID·node·boot ID 범위 안에서만 비교한다. PID·FD·socket 주소만으로 노드나 수집 시점을 넘겨 연결하지 않는다.
- FD 보유자와 실제 요청 송신자를 구분한다. 연결·RPC 성공을 침해·명령 성공·호스트 탈출로 자동 판정하지 않는다.
- 기존 기능의 결과 변경은 이 기능에 필요한 UNIX 소켓 증거 정정 범위로 제한하고, 변경 근거를 회귀 비교에 남긴다.
- 새 명령의 일반 조회는 분석 상태를 명확히 표시하며, 터미널 제어문자는 기존 safe_text 처리로 escape한다.
- 구현 시 작업 단위 검증과 Ponytail 검수를 수행한다. 커밋·푸시는 별도 실행 지시 범위를 확인하며, 수행할 경우 상위 AGENTS.md의 한국어 메시지·작업 브랜치 규칙을 따른다.

## Review Focus

1. 이름 없는 UNIX 클라이언트, bind mount로 바뀐 경로, abstract 주소: 경로 문자열 대신 peer 관계로 식별하며 미해결 관계를 보존한다. Task 1·2 테스트에 포함한다.
2. inherited/shared FD, PID 재사용, 동일 주소의 다중 노드: 단일 송신자로 확정하거나 서로 다른 연결을 합치지 않는다. Task 1·3 테스트에 포함한다.
3. 이미 소비된 skb 앞부분, fragment 누락, 비원자적 큐: 잔존 데이터와 unread 데이터를 나누고 불연속을 숨기지 않는다. Task 4 테스트에 포함한다.
4. 연결 중간의 HTTP/2, HPACK 상태 유실, 동시 stream: 복원되지 않은 method·방향·응답을 만들어내지 않는다. Task 5 테스트에 포함한다.
5. 정상 kubelet·관리 도구, grpc-status와 ExecSync exit code의 차이, Exec의 URL 응답: 정상 활동도 보존하고 RPC 결과 이상의 의미를 부여하지 않는다. Task 6·7 테스트에 포함한다.

## Requirements

### 1. 조사자가 답할 질문

- 어떤 node·Pod·container의 어떤 FD 보유 프로세스가 제어 소켓에 연결되어 있는가?
- 상대 endpoint가 containerd·CRI-O 계열이라고 판단한 근거는 무엇인가?
- 어느 방향의 어떤 바이트에서 어떤 service/method와 대상 container ID를 복원했는가?
- 응답을 같은 연결·stream에 연결할 수 있는가? RPC 결과와 작업 결과는 각각 무엇인가?
- 어떤 증거가 빠져 있으며, 그 때문에 무엇을 판단할 수 없는가?

과거의 모든 호출을 복원하는 감사 로그 기능이 아니다. 메모리 수집 시점에 남은 연결과 버퍼에 대한 관측이다. 현재 연결이 없다는 이유로 과거 사용이 없었다고 결론 내리지 않는다.

### 2. 현재 코드에서 확인한 출발점

검토 기준: rrudrok v0.4.0, HEAD 0bcf787. 실행 테스트가 아니라 코드 확인 결과다.

| 코드 | 재사용 가능 부분 | 보완할 부분 |
|---|---|---|
| crates/rrudrok-kernel/src/processes.rs:526 | process_key·FD → file·inode·socket 주소 | sender와 FD holder 분리, 소켓 path 해석의 mount 문맥 보존 |
| crates/rrudrok-kernel/src/network.rs:302 | UNIX path, peer_sk_address | 길이 기반 abstract 주소, 목록에 없는 peer의 제한적 탐색 |
| crates/rrudrok-kernel/src/network.rs:338 | receive/write 큐 순회 | 제어 연결별 예산, 원본과 불연속·소비 위치 보존 |
| crates/rrudrok-kernel/src/network.rs:1002 | payload 해시, 512바이트 텍스트 미리보기 | 비출력 문자가 치환되므로 이 미리보기에서 RPC를 해석하면 안 됨 |
| crates/rrudrok-kernel/src/network.rs:1055 | CRI 문자열 힌트 | protobuf·HTTP/2 해석이 아님. 새 기능에서 확정 증거로 사용하지 않음 |
| crates/rrudrok-kernel/src/processes.rs:1021 | syscall 버퍼 해시·256바이트 미리보기 | 이 역시 원본 스트림이 아님. 1차 CRI 파서 입력에서 제외 |
| crates/rrudrok-storage/src/writer.rs:947 | 소켓·소유자 저장 | peer_sk_address가 kernel_sockets INSERT에 포함되지 않음 |
| crates/rrudrok-storage/src/writer.rs:985 | 소켓 payload 집계 | kernel_socket_states는 INET 쪽 레코드이며 UNIX 큐 보관 경로로 의존하면 안 됨 |
| crates/rrudrok-storage/src/writer.rs:109 | BinPackWriter | 원본 바이트를 blobs/captured.bin에 저장하고 record_refs로 추적 가능 |
| crates/rrudrok-storage/src/writer.rs:1967 | Pod inventory 보완 | 보완 이후 새 관계를 생성해 Pod 귀속 정보를 사용 |

따라서 기존 analysis.db의 미리보기만으로 이 기능을 완성할 수 없다. 원본 KernelDump를 다시 분석해야 peer 및 바이트 정보를 새 결과에 저장할 수 있다.

### 3. 대안과 권고

| 접근 | 장점 | 한계 | 권고 |
|---|---|---|---|
| 경로·문자열 검색만 추가 | 작고 빠름 | 연결 주체·요청 구조·방향을 입증하기 어려움 | endpoint 후보 탐색으로만 사용 |
| 구조 기반 연결 복원 후 제한된 프로토콜 해석 | 기존 코드 활용, 부분 증거도 유용하게 제공 | 원본 바이트·gap 모델과 파서 필요 | 채택 제안 |
| 수집기 추적·감사 로그·라이브 API까지 통합 | 시간 순서와 실제 결과 보강 가능 | 입력 계약과 운영 범위 확대 | 후속 기능으로 분리 |

### 4. 출시 범위

**M1: 연결 조회 MVP — Task 1~3.** containerd·CRI-O 및 명시적 사용자 endpoint 규칙의 AF_UNIX 연결 후보, 양쪽 FD 보유자, peer 근거, Pod 귀속, 누락 이유를 조회한다. 연결 방향을 못 정하면 endpoint A/B로 표시한다. 경로가 같은 파일을 찾은 것만으로 특정 Pod에 소켓이 노출되었다고 표시하지 않는다.

**M2: CRI 요청·응답 — Task 4~7.** runtime.v1.RuntimeService의 제한된 unary 요청을 해석한다. 프로토콜 기준은 kubernetes/cri-api v0.34.0의 api.proto이며, 이는 모든 Kubernetes·runtime 버전을 검증했다는 뜻이 아니다.

- 의미 해석: RunPodSandbox, CreateContainer, StartContainer, StopContainer, RemoveContainer, ExecSync, Exec, Attach, PortForward.
- 정상 대조군: Version, Status, ListContainers. 지원하지 않는 method는 원래 path 및 raw reference를 남기고 unsupported_method로 표시한다.
- 대상 정보: container ID, sandbox ID, command 인자 배열, 요청의 Pod metadata, image, 명시적으로 복원된 privileged/namespace/mount 필드. 요청자가 적은 Pod metadata는 관측된 호출자 Pod와 별도 필드로 저장한다.
- 첫 범위는 평문 HTTP/2 gRPC, 압축 플래그 0. gzip 등 압축 메시지는 unsupported_encoding으로 남긴다.
- containerd native API, shim ttrpc, Docker HTTP API, 원격 TCP/TLS, CRI v1alpha2는 의미 해석 대상에서 제외한다. endpoint 후보가 발견되면 프로토콜 미지원 상태로 보존한다.
- PodDump 힙·daemon core·syscall 버퍼의 임의 문자열을 소켓에 자동 귀속시키지 않는다. 정확한 객체/FD 연결을 갖춘 보강 수집은 후속 단계다.

## Evidence Contract

### 5. 독립적인 관측 사실과 판정

단일 위험 점수나 단조 증가하는 단계 대신 facts 배열과 별도 결과 필드를 쓴다. 응답만 남고 요청이 없는 경우도 표현한다.

| fact | 최소 근거 | 의미하지 않는 것 |
|---|---|---|
| endpoint_candidate | 알려진 경로 규칙, 명시적 규칙 또는 daemon 근거 | 실제 런타임 endpoint 확정, Pod 접근 가능성 |
| peer_link_observed | 유효 AF_UNIX peer 포인터와 동일 수집 범위 | 특정 프로세스가 과거에 connect 호출을 실행했다는 사실 |
| bidirectional_peer_observed | 양쪽 peer의 상호 참조 | 수집의 원자성 |
| rpc_header_observed | 검증 가능한 HTTP/2 헤더와 method path | 요청 본문 복원·전송 완료 |
| rpc_request_decoded | 문맥이 알려진 method와 완전한 gRPC 요청 메시지 | 서버 처리 성공 |
| rpc_response_decoded | 같은 connection·stream의 해석 가능한 응답 | 요청 전체가 복원되었다는 사실 |
| rpc_status_observed | 대응 stream의 grpc-status trailer | 명령 exit code 0 또는 지속적인 상태 변화 |

공통 상태는 complete / partial / unavailable / unsupported. 사유는 peer_unreadable, missing_isf_field, raw_not_preserved, capture_gap, boundary_unknown, hpack_context_missing, sender_ambiguous, unsupported_encoding, unsupported_method, budget_exceeded, malformed_input 등을 사용한다.

grpc-status=0은 RPC 성공이다. ExecSync는 완전한 응답에서 stdout·stderr·exit_code를 별도 해석한다. Exec·Attach·PortForward의 URL 응답은 streaming endpoint 준비 결과이며 실제 명령 실행·attach·port forwarding 완료로 표시하지 않는다. HTTP 상태 200만으로 gRPC 성공을 판단하지 않는다.

정상 kubelet·운영 도구 호출도 결과에 포함한다. comm이 kubelet이거나 Pod가 kube-system에 있다는 이유만으로 신뢰하거나 숨기지 않는다. caller_role은 workload / host_daemon_candidate / host_process / unknown으로 표시하고 근거를 붙인다. caller Pod와 대상 container의 Pod가 다르면 cross_pod_target 관측을 표시하되 공격 판정은 하지 않는다.

### 6. 연결과 바이트의 정합성

- connection 식별은 capture_id, node_name, boot_id, 정렬된 socket 주소 쌍을 기준으로 한다. 경로가 같다는 이유로 다른 소켓을 합치지 않는다.
- endpoint에는 길이와 주소 종류(pathname / abstract / unnamed / unreadable)를 보존한다. abstract 주소 내부 NUL과 비UTF-8 바이트를 삭제하지 않는다.
- 알려진 경로 /run/containerd/containerd.sock, /var/run/containerd/containerd.sock, /run/crio/crio.sock, /var/run/crio/crio.sock, /run/k3s/containerd/containerd.sock은 후보 규칙이다. /var/run과 /run의 동일성·별칭을 분석기 호스트의 경로 정규화로 가정하지 않는다.
- FD holder는 process_key·task 주소·PID·starttime·FD 배열로 보존한다. 공유 FD는 모두 남긴다. UNIX skb sender 자격증명이나 직접적인 syscall 근거가 없으면 특정 holder를 유일 송신자로 확정하지 않는다.
- receive 큐는 해당 endpoint가 수신할 바이트다. 상대가 client인지 server인지 결정된 뒤 요청/응답 방향을 붙인다. UNIX 연결의 write queue를 TCP 송신 이력처럼 취급하지 않는다.
- sk_buff의 원본 길이·linear/fragment 위치·읽기 성공 범위·소비 offset·큐 순번을 보존한다. 소비 offset은 검증된 ISF와 kernel profile에서만 읽고, 없으면 unknown으로 남긴다.
- 이미 소비된 prefix는 residual, unread suffix는 queued로 구분한다. 어느 경우도 수집 시각을 RPC 실행 시각으로 사용하지 않는다.
- 한 큐 내부의 확인된 인접 구간만 이어 붙인다. 실패한 fragment를 건너뛰고 뒤 바이트를 붙이지 않으며 반대 방향 큐·다른 수집·힙 미리보기와 합치지 않는다.
- HTTP/2 시작 경계와 HPACK 문맥이 없는 조각은 candidate로 남긴다. 중간에서 임의로 시작한 decoder의 dynamic index 해석을 확정 근거로 사용하지 않는다.
- endpoint pair와 HTTP/2 stream ID가 함께 일치할 때만 요청과 응답을 연결한다. 같은 container ID나 command 문자열은 충분한 연결 키가 아니다.

### 7. 예산과 저장 계약

제안 기본값: 연결당 원본 4 MiB, 노드당 원본 64 MiB, 큐당 skb 64개, 연결당 HTTP/2 frame 16,384개·stream 256개, gRPC message 1 MiB, 연결당 조립된 message 총합 4 MiB, 헤더 압축/해제 결과 각각 64 KiB, HPACK table 최대 64 KiB. 모든 누적 길이는 checked arithmetic으로 처리한다. 초과 시 partial/budget_exceeded이며 기본값이 지원 범위를 제한함을 출력한다. 큰 ExecSync 응답은 전체 복원을 보장하지 않는다.

endpoint/연결을 먼저 식별하고 정렬된 connection 순서로 예산을 배분한다. 기존 전역 payload 제한 때문에 뒤에 발견한 제어 소켓이 우연히 누락되지 않게 별도 예산을 사용한다. 기존 report 구조를 유지해 노드당 최대 64 MiB의 원본을 보관하며 파서는 연결별로 실행한다. 조립한 메시지는 해석 후 해제하고, ControlCall에는 원본 복사본 대신 evidence reference를 남긴다. report 원본은 출력 완료 뒤 해제한다. 병렬 노드 수만큼 raw 예산이 합산될 수 있음을 메트릭에 포함한다.

새 출력은 schema v5를 제안한다. schema v2/v4 입력 조회는 유지하고 기존 결과를 자동 migration하지 않는다.

- control_socket_connections: connection ID, scope, endpoint A/B, endpoint 후보·확신 근거, peer 사실, caller role, coverage, detail record reference.
- control_socket_owners: connection/endpoint, process_key, task/PID/starttime/FD, Pod UID·container ID, holder/sender 후보 구분.
- control_socket_evidence: evidence ID, connection, input ID, socket·skb 주소, queue kind/index, source spans, consumed offset, coverage/gap 사유, blob 파일·offset·length·SHA-256.
- control_socket_calls: call ID, connection·stream ID, API family/service/method, 요청 대상 ID·별도 Pod metadata, 해석 필드 JSON, facts, grpc_status, exit_code, response_semantics, evidence references, status/reasons.

원본은 기존 blobs/captured.bin, 상세 메타데이터는 records/details.jsonl을 사용한다. payload 원문을 SQLite·JSONL에 중복 삽입하지 않는다. 기존 captured.bin 소비자의 offset과 artifact hash를 보존한다. cluster 병합은 새 표와 모든 연결 키·record/blob reference에 node scope를 일관되게 적용하고 원본 node bundle을 참조한다.

## Interfaces

모든 이름은 새 API 제안이며 현재 존재한다고 주장하지 않는다. core 공통 모델, kernel 수집, storage 결합, CLI 표시의 경계를 유지한다.

| 타입 | 위치와 필수 내용 |
|---|---|
| CaptureScope | core/control_socket.rs: capture_id, node_name, boot_id |
| ControlSocketOptions | core/control_socket.rs: endpoint_rules, 위 바이트·개수 제한. Default 구현 |
| UnixEndpointRecord | core/control_socket.rs: socket 주소, socket type/state, netns, 길이 있는 name bytes/kind, peer, metadata status |
| SocketHolder | core/control_socket.rs: process_key, task, PID, starttime, FD, Pod/container identity |
| ControlConnection | core/control_socket.rs: scoped ID, endpoint A/B, holders, role evidence, facts, status/reasons |
| ControlEvidenceChunk | core/control_socket.rs: connection/endpoint, queue와 ordinal, source spans, bytes, consumed offset, gap·coverage. bytes는 blob으로 분리 저장 |
| ControlCall | core/control_socket.rs: scoped connection/stream, method, request/response decoded fields, evidence IDs, status와 결과 의미 |
| ControlConnectionInput | core/control_socket.rs: ControlConnection과 해당 연결의 ControlEvidenceChunk 배열 |
| DecodedGrpcStream | core/control_protocol/mod.rs: connection/stream ID, method path, content-type, 요청/응답 메시지와 source spans, grpc-status, transport facts, status/reasons. 다음 단계에서 소비하는 연결별 임시 결과 |
| ControlTrace | core/control_socket.rs: connections, evidence chunks, calls, diagnostics |
| ControlTraceWriteSummary | storage/control_socket.rs: 저장 건수·누락 건수·예산 사용량 |
| ControlSocketView | storage/reader.rs: feature_status, connections/calls, unavailable reasons. bytes 대신 blob reference |

구체적인 공개 함수 계약:

    kernel::control_socket::build_control_connections(
        scope: &CaptureScope, endpoints: &[UnixEndpointRecord],
        holders: &[SocketHolder], options: &ControlSocketOptions
    ) -> Vec<ControlConnection>

    kernel::control_socket::scan_control_endpoints(
        kernel: &LinuxKernel, processes: &[ProcessRecord], fds: &[KernelFdRecord],
        sockets: &[KernelSocketRecord], options: &ControlSocketOptions
    ) -> Vec<UnixEndpointRecord>

    kernel::control_socket::scan_control_queue_evidence(
        kernel: &LinuxKernel, connections: &[ControlConnection],
        options: &ControlSocketOptions
    ) -> Vec<ControlEvidenceChunk>

    core::control_protocol::decode_grpc_streams(
        input: &ControlConnectionInput, options: &ControlSocketOptions
    ) -> Vec<DecodedGrpcStream>

    core::control_protocol::decode_cri_calls(
        input: &ControlConnectionInput, options: &ControlSocketOptions
    ) -> Vec<ControlCall>

    storage::control_socket::persist_control_trace(
        tx: &Transaction<'_>, trace: &ControlTrace,
        details: &mut JsonlPackWriter, blobs: &mut BinPackWriter
    ) -> anyhow::Result<ControlTraceWriteSummary>

    AnalysisReader::control_sockets(&self, filter: &QueryFilter)
        -> anyhow::Result<ControlSocketView>

pure decoder와 연결 생성기는 파일·네트워크 IO를 수행하지 않는다. 메모리 읽기 실패는 레코드의 status/reasons로 표현하고, 저장 IO 실패만 전체 쓰기 오류로 반환한다. KernelAnalysisReport에 control_trace를 추가하고, storage에서 inventory 보완 뒤 owner identity를 채운다. query filter는 기존 node/pod/pid/target-id를 재사용하며 source holder 기준을 기본으로 한다. CaptureScope는 orchestration이 해당 입력 실행의 run ID·input ID와 node·boot ID로 생성해 kernel에 전달하며, cluster 병합 시에도 원래 수집 scope를 유지한다.

## Implementation Tasks

### Task 1: 연결 모델과 순수 관계 생성

**Files:** Create core/src/control_socket.rs, kernel/src/control_socket.rs, kernel/tests/control_socket_tests.rs; Modify 두 crate의 src/lib.rs. 경로는 모두 crates/rrudrok-* 아래다.

**Interfaces:** 위 CaptureScope, ControlSocketOptions, UnixEndpointRecord, SocketHolder, ControlConnection 및 build_control_connections를 제공한다.

- [ ] 변경 전 HEAD와 기존 분석 바이너리를 보존하고 기존 workspace 테스트 결과를 기록한다. 사용 가능한 대표 덤프가 있으면 baseline을 먼저 저장하고, 없으면 Task 7의 새 실험 입력을 보존한 구버전 바이너리에도 동일하게 분석시킨다.
- [ ] nameless_client_resolves_via_peer: 이름 없는 A가 containerd 후보 B를 peer로 가리키면 한 연결을 만들고 A의 Pod/FD holder를 보존하는 실패 테스트를 작성한다.
- [ ] same_path_is_not_same_connection, shared_fd_preserves_all_holders, cross_capture_addresses_never_merge, comm_alone_does_not_trust_daemon, abstract_name_preserves_embedded_nul 테스트를 작성한다.
- [ ] cargo test -p rrudrok-kernel --test control_socket_tests --locked 실행에서 새 API 미구현에 의한 실패를 확인한다.
- [ ] 모델과 결정적 정렬·중복 제거를 구현한다. reciprocal peer 여부와 역할 미확정을 별도로 보존하고 단일 sender를 추측하지 않는다.
- [ ] 같은 명령으로 PASS를 확인하고 JSON serialize/deserialize round-trip에서 name bytes와 facts 보존을 확인한다.

### Task 2: 실제 UNIX endpoint 메타데이터 복원

**Files:** Modify kernel/src/control_socket.rs, kernel/src/network.rs, kernel/src/lib.rs, storage/src/cluster.rs; Test kernel/tests/control_socket_tests.rs 및 test fixture helpers.

**Interfaces:** scan_control_endpoints를 제공한다. 기존 network 결과는 출발 주소 집합으로만 사용하고 문자열 preview를 식별의 확정 근거로 사용하지 않는다.

- [ ] ISF·메모리 fixture로 unnamed_client_peer_not_in_fd_list, unix_address_length_bounds, unreadable_peer_is_partial, cyclic_peer_stops, missing_layout_is_unavailable 실패 테스트를 작성한다.
- [ ] 위 kernel 테스트 명령으로 실패를 확인한다.
- [ ] FD와 기존 소켓에서 시작해 AF_UNIX SOCK_STREAM peer를 최대 2 hop·노드당 추가 4096 endpoint까지 탐색한다. 초과·잘못된 pointer·서로 다른 family를 진단한다.
- [ ] unix_address.len 및 sockaddr_un 경계를 ISF로 검증한다. 이 기능에 새 임의 오프셋 fallback을 추가하지 않는다. endpoint 경로만 발견한 경우 연결/Pod 노출 상태로 승격하지 않는다.
- [ ] PASS와 기존 kernel 사용 crate의 컴파일을 확인한다. M1은 검증한 ISF fixture 범위를 명시하고 범용 커널 지원을 주장하지 않는다.

### Task 3: 연결 조회 MVP 저장·CLI

**Files:** Create storage/sql/schema_v5.sql, storage/src/control_socket.rs, storage/tests/control_socket_storage_tests.rs; Modify storage/src/{writer,reader,lib,cluster}.rs, cli/src/{main,render,workspace}.rs, cli/tests/cli_tests.rs, kernel/src/lib.rs.

**Interfaces:** persist_control_trace, ControlTraceWriteSummary, AnalysisReader::control_sockets, ControlSocketView를 제공한다. M1에서는 calls/evidence가 비어 있어도 연결은 표시한다.

- [ ] v5_connection_roundtrip, old_v2_v4_reports_unavailable, two_nodes_same_socket_addresses, holder_pod_filter, shared_owner_not_duplicated, blob_reference_scope_roundtrip 실패 테스트를 작성한다.
- [ ] cargo test -p rrudrok-storage --test control_socket_storage_tests --locked 실행으로 실패를 확인한다.
- [ ] schema 초기화는 V1→V2→V4→V5 및 user_version=5를 사용하고 각종 schema metadata도 일치시킨다. 기존 데이터 읽기 경로는 table/column capability 확인을 유지한다.
- [ ] show control-sockets 명령과 Pod dossier의 section 13 / control을 추가한다. --node, --pod, --pid, --detail, --json, inspect 및 record_refs를 연결한다. 출력에 소켓 경로·FD holder·peer 상태·기능 coverage를 표시한다.
- [ ] analyze에 반복 가능한 --control-socket-path <PATH>를 추가한다. UTF-8 pathname의 정확한 일치 규칙을 기본 endpoint 규칙에 더할 뿐 신뢰·연결 확정으로 취급하지 않는다. NodeInputSpec의 control_socket_options를 통해 kernel까지 전달하고 case 기반 실행에서도 같은 옵션을 적용한다. 예산은 첫 버전에서 상수 기본값으로 고정한다.
- [ ] 새 표는 처음부터 cluster 결과에 병합한다. 로컬 소켓 주소를 cross-node 통신으로 연결하지 않는다. endpoints의 경로와 blob reference가 노드별 원본에 정확히 돌아가는지 확인한다.
- [ ] storage 테스트와 cargo test -p rrudrok-cli --test cli_tests --locked PASS를 확인한다. M1 결과를 독립적으로 검토 가능한 상태로 만든다.

### Task 4: 원본 큐 바이트와 gap 보존

**Files:** Modify kernel/src/control_socket.rs, kernel/src/network.rs, core/src/control_socket.rs, storage/src/control_socket.rs; Test kernel/tests/control_socket_tests.rs, storage/tests/control_socket_storage_tests.rs.

**Interfaces:** scan_control_queue_evidence 및 ControlEvidenceChunk를 제공하고 기존 persist_control_trace에 원본 blob 저장을 연결한다.

- [ ] missing_middle_fragment_is_gap, consumed_prefix_not_unread, unknown_consumed_offset_stays_unknown, receive_queue_direction_is_local, nonlinear_layout_unavailable, deterministic_budget_cutoff 실패 테스트를 작성한다.
- [ ] kernel/storage 대상 테스트 명령으로 실패를 확인한다.
- [ ] skb metadata·linear data·fragments를 원본 source spans로 보존한다. linear 길이 제한 후 fragment를 이어 붙이는 기존 텍스트 복원 결과를 새 원본 증거로 재사용하지 않는다.
- [ ] unix_skb_parms.consumed 및 fragment 배치는 실제 ISF/profile에서 검증한다. 지원하지 않는 fragment/frag_list는 gap으로 남긴다. 이미 소비된 부분과 unread 부분을 모두 보관할 경우 각각의 의미를 표시한다.
- [ ] ControlSocketOptions 예산을 바이트 할당 전에 검사하고 blob의 offset/length/SHA-256을 생성한다. 읽기 실패는 가용한 범위를 유지하면서 partial로 반환한다.
- [ ] 테스트 PASS 및 임의 바이트·NUL 포함 blob round-trip을 검증한다. raw_not_preserved인 구 DB를 complete로 승격하지 않는다.

### Task 5: 제한된 HTTP/2·gRPC 복원

**Files:** Create core/src/control_protocol/{mod,http2}.rs, core/tests/control_protocol_tests.rs, core/tests/fixtures/control_protocol/; Modify core/src/lib.rs, core/Cargo.toml, workspace Cargo.toml/Cargo.lock.

**Interfaces:** decode_grpc_streams와 DecodedGrpcStream을 제공한다. Task 6의 decode_cri_calls가 이 함수를 호출한다. connection·방향별 HPACK 상태와 stream별 DATA 조립을 분리한다.

- [ ] fragmented_headers_and_data, interleaved_streams_do_not_mix, trailers_only_response, missing_hpack_history_is_partial, gap_never_yields_complete_rpc, oversized_frame_and_header_stop, compressed_message_is_unsupported 실패 테스트를 작성한다.
- [ ] cargo test -p rrudrok-core --test control_protocol_tests --locked 실행에서 실패를 확인한다.
- [ ] HTTP/2 frame header·type·flags·stream ID·HEADERS/CONTINUATION·padding·DATA·trailer 경계를 검사한다. unknown frame은 규격에 맞게 건너뛰되 방향별 HPACK 문맥을 임의 초기화하지 않는다.
- [ ] HPACK/Huffman은 httlib-hpack 0.1.3을 사용하고 wrapper에서 입력·출력·table 크기를 제한한다. malformed/budget 입력에 대해 panic이나 무제한 할당이 없는지 확인한다. 연결 중간에서는 static/literal로 독립 검증 가능한 헤더만 부분 관측으로 남긴다.
- [ ] gRPC의 5바이트 메시지 prefix와 길이를 확인한다. 메시지는 여러 DATA frame에 걸쳐 조립할 수 있지만 확인되지 않은 gap을 넘지 않는다. 프레임 경계를 찾기 위한 제한적 탐색 결과는 candidate이며 complete로 승격하지 않는다.
- [ ] 대상 테스트 PASS, cargo +1.85.0 check -p rrudrok-core --locked 및 기본 워크스페이스 빌드를 확인한다. 의존성 한계가 예산 검증을 충족하지 못하면 도입을 보류하고 이 단계의 대안을 다시 설계한다.

### Task 6: CRI 의미 해석과 관측 결과 연결

**Files:** Create core/src/control_protocol/cri.rs; Modify core/src/control_protocol/mod.rs, core/src/control_socket.rs, kernel/src/control_socket.rs, storage/src/control_socket.rs; Test core/tests/control_protocol_tests.rs 및 storage/tests/control_socket_storage_tests.rs.

**Interfaces:** decode_cri_calls를 제공한다. 검증된 연결별 ControlConnectionInput만 받아 ControlCall 배열을 반환한다.

- [ ] cri_execsync_preserves_command_and_exit, exec_url_is_prepared_not_executed, grpc_ok_with_nonzero_exit_is_not_command_success, request_without_response_stays_unknown, same_stream_different_connection_not_paired, untrusted_pod_metadata_not_caller_identity 실패 테스트를 작성한다.
- [ ] core/storage 대상 테스트 명령으로 실패를 확인한다.
- [ ] cri-api v0.34.0의 필드 번호·형식을 기준으로 지원 method에 필요한 prost Message 부분 모델만 정의한다. protobuf wire parser를 새로 만들지 않고, 알 수 없는 필드는 원본 바이트로 보존한다. 일반 빌드에 protoc를 요구하지 않는다.
- [ ] method path가 확인되지 않으면 동일 모양의 protobuf를 특정 method로 단정하지 않는다. 완전한 메시지에만 proto3 기본값을 적용하고 잘린 응답의 exit_code를 0으로 채우지 않는다.
- [ ] source holder Pod와 요청 대상 container ID의 inventory Pod를 별도로 연결한다. target identity 미해결·ID prefix 충돌은 unknown으로 남긴다. 정상 관리 호출은 그대로 포함한다.
- [ ] grpc-status, exit_code, response_semantics 및 근거 ID를 저장·표시한다. existing chains와의 연결은 control call record reference를 추가하는 수준으로 제한하고 공격 전파 체인을 자동 생성하지 않는다.
- [ ] 대상 테스트 PASS 및 requests/response fixture 정답과 정확히 일치하는 필드 비교를 수행한다.

### Task 7: 실제 덤프 검증과 문서화

**Files:** Create tests/runtime-control-sockets/의 시나리오 정의·검증 스크립트; Modify docs/SCENARIO_ANALYSIS.md 및 구현 완료 후 README.md. 대용량 덤프·생성 결과는 outputs/ 아래에 두며 저장소에 커밋하지 않는다.

**Interfaces:** Linux 실험은 KernelDump·ISF·선택적 PodDump를 생성하며, 정답은 별도 oracle 파일로 검증 스크립트에만 제공한다. 분석기에는 oracle PID/주소/정답 필드를 입력하지 않는다.

- [ ] 기존 동일 덤프의 v4 결과를 baseline으로 저장하고 새 결과와 공통 프로세스·FD·INET 소켓·기존 체인 필드를 비교하는 검증 스크립트를 작성한다. run ID·생성 시각만 정규화한다.
- [ ] 격리된 Linux 테스트 환경에서 정상 kubelet, 호스트 관리 도구, 런타임 소켓을 명시적으로 공유한 테스트 Pod, 소켓 경로 문자열만 가진 decoy를 준비한다. 기존 운영 클러스터에는 접근하지 않는다.
- [ ] named/unnamed endpoint, custom 경로, 공유 FD, successful/failed ExecSync, Exec URL 응답, 다른 Pod 대상 호출, 큐에 없는 과거 호출을 포함한다. 첫 실증 범위는 containerd CRI와 해당 커널/ISF로 제한하고 CRI-O는 별도 실증 이후 지원 표에 추가한다.
- [ ] 빠르게 소모되는 큐의 한계를 측정한다. 제어된 queue 유지 fixture는 파서 검증용으로 표시하고 자연 상태의 실환경 회수율과 분리한다. 현재 수집 정책이 바이트를 제외하면 수집기 옵션 개선 요구사항을 별도 기록한다.
- [ ] 불완전 입력에서 허위 성공·단일 sender·가공된 method를 출력하지 않는지 확인한다. 바이트·frame 예산 도달은 재현 가능해야 한다.
- [ ] cargo fmt --all --check, cargo clippy --workspace --all-targets -- -D warnings, cargo test --workspace --locked를 실행한다. 기존 CI OS matrix와 MSRV 검증을 확인한다. 구조 테스트 통과와 Linux 실제 덤프 검증을 별도로 보고한다.
- [ ] Ponytail로 불필요한 자체 protocol 구현·범용 plugin 추상화·원문 중복 저장을 검수한다. 이 기능과 무관한 리팩터링은 포함하지 않는다.
- [ ] 시나리오 문서에 지원한 kernel/runtime/ISF, 명령, 관측 결과, 누락 원인, baseline 차이와 성능·출력 크기 증가를 기록한다. 실제 수치가 확보되기 전에 처리 시간·정확도·회수율 목표 달성을 주장하지 않는다.

## CLI Proposal

    rrudrok show control-sockets
    rrudrok show control-sockets --pod namespace/pod --detail
    rrudrok show control-sockets --node node-a --pid 1234 --json
    rrudrok show pod namespace/pod --section control
    rrudrok inspect <control-connection-or-call-id>

요약에는 node/Pod, FD holder PID·FD, endpoint, peer 근거, API method, RPC 결과, coverage를 표시한다. detail에는 owner 목록, 원본 socket/byte 위치, 누락 사유, 요청 대상 identity를 표시한다. 현재 섹션 01~12는 유지하고 13을 추가한다.

예시 출력은 구현 목표를 설명하는 가상 데이터다:

    Pod: demo/tool-pod   FD holder: pid=1234 fd=7
    Endpoint: /run/containerd/containerd.sock
    Peer: reciprocal   Sender: ambiguous (2 FD holders)
    API: runtime.v1.RuntimeService/ExecSync
    Target container: abc...   Target Pod: demo/worker
    RPC status: OK   Command exit: 1
    Evidence: request + response + trailers   Coverage: complete message

이 결과는 해당 메시지 복원 범위가 완전하다는 뜻이며 연결 전체 이력이나 수집의 원자성을 뜻하지 않는다.

## Completion Criteria

- M1은 named/unnamed endpoint·peer·다중 holder를 정확히 저장·조회하고 v2/v4·다중 노드 결과를 안전하게 읽으면 독립적으로 완료할 수 있다.
- M2는 지원 범위 내 fixture의 요청·응답·방향·결과가 정답과 일치하고, gap/HPACK 유실/예산 초과를 unknown·partial로 남겨야 한다.
- 최종 지원 표에는 실제 Linux 덤프로 검증한 kernel/ISF/runtime 조합만 기재한다. synthetic parser 테스트만 통과한 조합은 별도로 표시한다.
- 지원하지 않는 구조·프로토콜 때문에 전체 분석이 중단되거나 기존 데이터를 조용히 손상시키지 않는다.
- 계획 작업의 완료는 이 문서 작성·검토까지다. 제품 구현 및 실험은 후속 실행 요청의 범위다.

## References

- [CRI v1 API, 고정 기준 v0.34.0](https://github.com/kubernetes/cri-api/blob/v0.34.0/pkg/apis/runtime/v1/api.proto): method 및 응답 의미의 기준.
- [gRPC over HTTP/2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md): 헤더·메시지·trailer 경계. 구현 fixture에는 참조 시점 commit을 기록한다.
- [RFC 9113 HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html), [RFC 7541 HPACK](https://www.rfc-editor.org/rfc/rfc7541.html): frame와 header compression 문맥.
- [Linux v6.8 af_unix.h](https://github.com/torvalds/linux/blob/v6.8/include/net/af_unix.h): unix_address 길이, peer, consumed 모델의 예시. 다른 커널의 동일 배치를 보장하지 않는다.
- [containerd ttrpc protocol](https://github.com/containerd/ttrpc/blob/main/PROTOCOL.md): CRI gRPC와 분리해야 하는 프로토콜 범위.
- [prost 0.14.6](https://docs.rs/prost/0.14.6/prost/), [httlib-hpack 0.1.3](https://docs.rs/httlib-hpack/0.1.3/httlib_hpack/): 재사용할 parser 의존성 후보의 API.
