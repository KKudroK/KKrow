# 런타임 제어 소켓 추적

`show control-sockets`는 KernelDump의 UNIX 연결과 남은 수신 바이트를 해석합니다. PodDump에서 확인한 Pod·프로세스 문맥을 함께 사용합니다. 분석 중 Kubernetes API나 런타임 소켓에 접속하지 않습니다.

## 조회

```bash
rrudrok show control-sockets --pod namespace/pod --detail
rrudrok show control-sockets --pod namespace/pod --detail --json
rrudrok show pod namespace/pod --section control
```

`--node`, `--pod`, `--pid`, `--target-id`, `--limit`, `--offset`, `--all`, `--detail`, `--json`을 사용할 수 있습니다. Pod 필터는 FD 보유자 기준입니다. `--target-id`는 저장된 PodDump 분석 대상 ID를 받습니다. 기존 `processes.target_id` 연결로 같은 노드·수집·부팅 범위의 FD 보유자를 선택하며 process key, container ID, PID만으로 대신 매칭하지 않습니다. 여러 노드에서 같은 대상 ID가 발견되면 `--node` 또는 노드 접두사를 포함한 ID로 구분합니다. PodDump와 연결되지 않은 커널 프로세스는 `--pid`로 조회합니다. 상세 근거와 원본 바이트 참조는 `--detail --json`으로 출력합니다. 일반 출력은 기존 청록색 제목·상태색·너비에 맞춘 표를 사용합니다.

```bash
rrudrok analyze --case case.json \
  --control-socket-path /custom/runtime.sock --verify-hashes -o result
```

사용자 경로는 기본 containerd·CRI-O 경로에 추가하는 정확 일치 후보입니다. `/var/run`과 `/run`을 분석기 호스트의 경로로 정규화하지 않습니다. 새 결과는 schema v5이며 기존 v2/v4는 읽기 전용으로 유지합니다. 구 결과에서 이 기능은 `unavailable / raw_not_preserved`입니다.

## 핵심 로직

1. **FD에서 연결 구성**: PodDump 대상에 국한하지 않고 커널에서 복원한 프로세스의 FD를 읽습니다. UNIX stream socket의 이름·peer를 ISF 필드로 복원하고 최대 2 hop을 탐색합니다. capture·node·boot 범위와 주소 쌍으로 연결 ID를 만듭니다. unnamed/abstract endpoint도 유지하며, 공유 FD 보유자를 한 명으로 축약하지 않습니다. 모순된 peer는 `partial / peer_conflict`로 보존하고 RPC 결합에서 제외합니다.
2. **원본 큐 보존**: receive 큐의 skb 순서, linear/fragment 범위, 읽기 실패 구간, `consumed_offset`을 저장합니다. 알려진 소비 위치를 기준으로 `residual`, `queued`를 구분하고 위치 미복원은 `unknown`으로 남깁니다. UNIX write 큐를 송신 이력으로 해석하지 않습니다. 원본은 `blobs/captured.bin`, 메타데이터는 JSONL에 저장하며 offset·length·SHA-256으로 연결합니다.
3. **HTTP/2와 gRPC 복원**: 연결·방향별 HPACK 문맥과 stream별 DATA를 분리합니다. HEADERS/CONTINUATION, padding, 5-byte gRPC prefix와 길이를 검사합니다. 불연속을 넘겨 조립하지 않으며 헤더 해석 실패 뒤의 압축 상태를 재사용하지 않습니다. 연결 중간에서 시작한 조각은 `boundary_unknown`을 유지합니다.
4. **CRI 필드 해석**: 검증된 method와 완전한 메시지에만 protobuf 모델을 적용합니다. 같은 연결·stream의 응답만 결합합니다. caller Pod와 요청자가 적은 Pod metadata, 대상 container의 inventory Pod는 별도 정보입니다. 다른 Pod 대상이라는 관측은 공격 판정이 아닙니다.
5. **결과의 의미 분리와 체인 연계**: `grpc_status=0`은 RPC 성공입니다. ExecSync의 `exit_code`는 별도 값이며 Exec·Attach·PortForward URL은 `streaming_endpoint_prepared`입니다. FD 보유자는 실제 송신자로 확정되지 않습니다. `complete`는 해당 메시지 복원 범위이며 전체 호출 이력을 뜻하지 않습니다. `show chains`는 `ControlTrace`와 `session_buffers`를 통합해 와이어 바이트가 확인된 체인(`evidence_kind = cri_wire_confirmed`, 양방향 단일 peer 확인 시 `HIGH`)과 단일 시점 `W1` CRI 소켓 큐가 비어 있을 때 `containerd` Go 런타임(`--daemon-core` 또는 커널 덤프 상주 VMA)에서 복원한 체인(`evidence_kind = server_runtime_inferred`)을 구분합니다. 서버 런타임 분석은 (1) 힙 잔존 객체나 GC 미검증 스택 단어만 있는 경우(`tier1_residual_object_only`, `LOW`) 발신자·자식을 연결하지 않고, (2) 활성 `ExecSync` 서버 고루틴의 `_func` GC 스택맵과 `mspan` 생존이 확인되면 활성 호출(`tier2_active_server_call`)로 보고하되 `kubelet`/`k3s` 호출은 `host_kubelet`, `http2Server.activeStreams`→`server_fd` 양방향 피어 불명·공유 FD는 `sender_unknown` 또는 `sender_ambiguous`, 다중 일치 자식은 `ambiguous_concurrent_exec`로 유보하며, (3) `gc_stackmap_and_mspan_verified` 요청·`activeStreams`→`server_fd` 양방향 단일 피어(예: Pod A)·정확한 `container_id`와 명령이 일치하는 유일한 `shim` 자식(예: Pod B → `memfd` 자식)이 모두 맞을 때만 `tier3_inferred_exec_chain`(`MEDIUM`)으로 연결합니다. `shim` 자식 실행은 3단계 파일 귀속(`open_fd_or_inflight_syscall` / `closed_fd_runtime_object_ref` / `co_located_in_pod_actor_unproven`)까지 구분해 연결합니다.

기능 전체의 ISF 누락은 capabilities에 보존하여 연결이 0개여도 `unavailable/partial`로 표시합니다. 개별 큐의 누락 사유와 byte coverage도 호출 결과에 전파됩니다.

## 지원 범위

평문 HTTP/2, 압축 플래그 0인 gRPC, CRI v1 RuntimeService의 RunPodSandbox, CreateContainer, StartContainer, StopContainer, RemoveContainer, ExecSync, Exec, Attach, PortForward, Version, Status, ListContainers를 해석합니다. 모델은 cri-api v0.34.0의 필요한 필드 부분집합이며 나머지 필드의 원본은 blob에 남습니다. 또한 Go 1.26/1.27(`-buildmode=exe|pie`, `CGO_ENABLED=0|1`) 호스트 `containerd`에서 `--daemon-core` ELF 코어 또는 커널 덤프 상주 VMA(`VmaAvailabilitySummary` 기록)를 통한 단일 시점 `W1` 활성 `ExecSync` 고루틴·`http2Server.activeStreams` 스트림-FD 매핑 복원을 지원하며, 지원되지 않는 Go 버전이나 `runtime.g` ABI 불일치는 허용하지 않습니다. TLS, 압축 메시지, native containerd API, ttrpc, Docker HTTP API, CRI v1alpha2 의미 해석은 지원하지 않습니다.

기본 제한은 연결 원본 4 MiB, 노드 원본 64 MiB, 큐당 skb 64개, 연결당 frame 16,384개·stream 256개, 메시지 1 MiB, 조립 DATA 4 MiB, 헤더·HPACK table 최대 64 KiB입니다. 제한 도달·부재를 바이트 0이나 성공으로 채우지 않습니다. 비원자적 수집으로 생기는 관측 차이는 완전한 통신 이력으로 해석할 수 없습니다. 지원되지 않는 frag_list 등은 gap으로 남습니다.

## 로컬 K3s 실증

2026-11-15, 별도 QEMU overlay의 Linux 6.8.0-142-generic, K3s v1.36.5+k3s1, containerd v2.3.4-k3s1.36에서 검증했습니다. 분석기는 macOS ARM64에서 실행했습니다. 기존 VM 이미지와 지정한 두 수집기의 소스는 수정하지 않았습니다.

- 지정한 `selectiveCollection/PodDump` 현재 소스로 client·worker·decoy 3개 Pod의 7개 프로세스를 수집했습니다.
- 지정한 `selectiveCollection/KernelDump` 현재 소스로 client Pod를 지정해 커널 메모리를 수집했습니다. `complete_for_policy`, payload 348,352,512 bytes, unavailable/unprocessed 0, verify 성공입니다. 이는 전체 RAM 또는 원자적 수집을 의미하지 않습니다.
- 실제 containerd에서 얻은 Version, Status, ExecSync(exit 0/7), Exec의 원본 wire를 별도 UNIX 수신 큐에 보존했습니다. 덤프에서 5/5 요청·응답을 복원했습니다. **제어된 보존 실험이며 자연 회수율이 아닙니다.**
- 실제 런타임 연결의 요청이 이미 소비된 경우에는 응답 상태만 관측하고 method는 unknown/partial로 남았습니다. 소켓 문자열만 가진 decoy에는 연결 0개였습니다.
- 호스트 containerd·K3s 연결, fork로 공유한 FD, 내부 NUL·비UTF-8 abstract 이름, 다른 Pod 대상, 저장 blob 해시를 확인했습니다.
- 같은 입력의 구 바이너리와 비교해 프로세스 145개, FD 55개, 소켓 70개의 의미 필드가 일치했습니다. 행 순번과 HashMap 순회로 달라지는 JSON 배열 pointer를 정규화했습니다. 이 실험의 기존 horizontal/cross-layer chain은 양쪽 모두 0개이며, 비어 있지 않은 체인은 기존 회귀 테스트가 별도로 다룹니다.
- debug 단일 실행은 baseline 55.47초, 최종 `analysis-verified` 결과 55.32초였습니다. 결과 묶음은 105,718,350 → 105,847,127 bytes, 새 원본 큐 증거는 2,157 bytes였습니다. 단일 실행 수치로 속도 개선을 주장하지 않습니다.
- 전체 분석 상태의 `partial`은 7건의 기존 Python/힙 미지원 진단을 포함합니다. 제어 소켓 기능의 ISF 상태는 `available`이며 오류는 0건입니다.

CRI-O 경로 규칙은 제공하지만 이번 실제 런타임 검증은 containerd에 한정됩니다. 나머지 CRI method, peer 충돌, 누락, 예산 초과, 다중 노드 주소 격리는 합성/저장소 테스트로 검증했습니다. Windows 실행과 다른 kernel/ISF 조합은 이번 실증 범위가 아닙니다.

검증 명령과 fixture는 [tests/runtime-control-sockets](../tests/runtime-control-sockets/README.md), 실제 덤프·결과·로그는 `outputs/control-socket-lab/`에 있습니다. `verification.json`은 실험 정답과 비교한 결과입니다.
