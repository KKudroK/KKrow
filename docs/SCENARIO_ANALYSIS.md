# rrudrok v0.3.0 시나리오별 메모리 포렌식 분석

**`rrudrok v0.3.0`은 커널 메모리(LiME)와 컨테이너 프로세스 메모리(PodDump ELF Core)를 함께 해석해, `kubectl` 상태 조회와 애플리케이션 로그만으로는 알기 어려운 실제 통신 경로·비밀정보 위치·평문 HTTP 요청/응답·파일리스 실행 흔적을 한 화면에 연결해 보여 줍니다.**

이 문서는 다섯 가지 실제 검증 시나리오(S1~S5)에서 일반 쿠버네티스 로그·명령이 보여 주는 정보와 `rrudrok v0.3.0`이 메모리에서 복원한 실제 결과를 나란히 비교합니다.

---

## 먼저 알아둘 쉬운 용어와 분석 조건

- **파드(Pod)**: 쿠버네티스에서 컨테이너 하나 이상을 묶어 실행하는 가장 작은 작업 단위입니다.
- **서비스 어카운트 토큰(JWT)**: 파드가 쿠버네티스 API 서버에 자신이 누구인지 증명할 때 쓰는 긴 서명 문자열입니다.
- **파일 디스크립터(FD)**: 실행 중인 프로그램이 파일이나 네트워크 소켓을 열어 둘 때 붙이는 번호(예: `fd=4`, `fd=6`)입니다.
- **conntrack DNAT**: 쿠버네티스 Service 가상 IP(VIP)로 보낸 통신을 리눅스 커널이 실제 백엔드 파드 IP로 바꿔 연결할 때 커널에 남기는 주소 변환 기록입니다.
- **TCP 시퀀스 번호**: 네트워크 통신에서 양쪽 프로그램이 주고받은 데이터 위치를 맞추는 숫자입니다. 두 노드의 숫자가 일치하면 실제로 연결된 통신임이 더 분명해집니다.
- **memfd**: 디스크에 파일을 저장하지 않고 메모리 안에서만 만들어 실행하거나 읽고 쓰는 임시 파일 통로입니다.
- **실행 메모리 영역(VMA)**: 프로그램이 실행 코드를 올려 두는 메모리 구역입니다. 원래 이미지 파일과 연결되지 않은 익명 구역(`anon_exec`)에 실행 권한이 있으면 런타임 변경이나 코드 주입 단서가 됩니다.
- **페이지 캐시(Page Cache)**: 리눅스 커널이 파일 내용을 빠르게 읽고 쓰려고 RAM에 보관하는 복사본입니다. 컨테이너에서 지운 파일이나 `/memfd:...` 내용도 페이지 캐시에 남아 있을 수 있습니다.

**분석 조건과 한계**

1. 다중 노드 수집은 각 노드를 차례로 덤프하므로 노드별 커널 시간 창(`KERN_BOOT_NS`) 시작·끝 시각이 몇 초씩 다릅니다. 클러스터 전체를 한 순간에 정지시키고 찍은 원자적 스냅샷이 아닙니다.
2. 네트워크 연결이나 같은 토큰·요청 ID 발견은 "두 파드 사이에 실제 통신이나 같은 메모리 데이터가 관측됐다"는 사실입니다. 이 사실만으로 자동 공격 전파를 확정하지 않으며, 연결이 보이지 않을 때 표시하는 `NO_CROSS_LINK`도 "수집된 범위 안에서 연결이 관측되지 않았다"는 뜻이지 무해를 뜻하지 않습니다.
3. 힙·내부 객체 구조 복원은 `Go 1.26`·`Go 1.27`과 네이티브/러스트(`C`·`C++`·`Rust`·`Tokio`)를 지원합니다. `CPython`이나 `Go 1.22` 같은 미지원 런타임은 힙 구조 복원을 `unsupported`로 분리해 두고, 읽기/쓰기 메모리 버퍼·소켓·FD·터미널(TTY)·페이지 캐시를 중심으로 복원합니다.

---

## 시나리오 요약 비교

| 시나리오 | 핵심 과제 | 기존 `kubectl`·앱 로그의 빈틈 | `rrudrok v0.3.0` 핵심 복원 결과 |
| --- | --- | --- | --- |
| **S1** `kforensics` (단일 노드) | 파일리스 실행·터미널 은폐·외부 유출 추적 | `HISTFILE=/dev/null`로 셸 기록 은폐, 위장 프로세스 이름 `[kworker/escape`, 디스크 없는 `memfd` 미노출 | `pts0`/`ptm0` 명령·출력 원문, `fd=4` 유출 체인, `DB_PASSWORD`·`API_KEY`·SA JWT, `/memfd:stealth_loader.bin` `336 B` 바이너리 추출 |
| **S2** `multi_node_attack` (3노드) | VIP 뒤 실제 백엔드 연결과 미끼 파드 분리 | Service VIP만 보이고 어떤 파드가 실제 백엔드에 닿았는지, 같은 토큰을 가진 `decoy-pod`가 통신했는지 불명확 | `frontend-pod -> VIP -> backend-pod` `conntrack_dnat_chain` (`tcp_seq_check: matched=true`, 오차 `0`), 비밀 계보, `decoy-pod` 체인 제외 |
| **S3** `alert_triage` (3노드) | 같은 `/export` 경보 2건 중 실제 유출 판별 | 로그에 두 건 모두 `/export`·`authorization=absent`로 찍혀 정상 점검과 실제 내보내기를 구분하기 어려움 | `probe`는 `health-check -> web-gateway -> report-api` `dry-run`(`rows_read=0`), `test`는 `10.244.207.0`의 `live` 유출(`record=LAB-CUSTOMER-1794534017-1`)로 분리 |
| **S4** `native_lab_001` (단일 노드) | C·C++·Rust·Tokio 객체·비밀정보 정확도 검증 | 네이티브 실행 파일 내부 자료구조와 환경변수 복사본이 어디에 남았는지 로그로 확인 불가 | 정답셋 검증(`verify_results.py`) `"passed": true`, 중복 제거 비밀정보 4건, Rust/Tokio/C++ 객체 112건 + 표준 라이브러리 필터링 55건 분리 |
| **S5** `multi_pod_analysis` (Schema v2) | 이전 분석 DB 읽기 호환 | 스키마가 올라가면 기존 Go 분석 결과를 다시 못 읽을 수 있음 | 기존 Schema v2 결과를 읽기 전용으로 그대로 조회(`pods=3`, `goroutines=36`, `pod-c` `go_value=15582` + 필터링 `5079`건) |

---

## S1. 단일 노드 침해·파일리스 실행·외부 유출 (`scenario_kforensics`)

### 결론부터 보기

공격자가 컨테이너 안에서 `HISTFILE=/dev/null`로 셸 기록을 끄고, 프로세스 이름을 커널 스레드처럼 `[kworker/escape`로 바꾸며, 디스크에 파일을 남기지 않는 `/memfd:stealth_loader.bin`을 실행해도 커널과 프로세스 메모리를 함께 분석하면 **누가 어떤 명령을 쳤고, 어떤 비밀값을 꺼냈으며, 어느 IP(`10.244.227.147:9999`)로 몇 바이트(`bytes_received: 1623`)를 보냈는지, 실행한 파일리스 바이너리까지** 복원할 수 있습니다.

### 기존 운영 정보와 메모리 포렌식 비교

- **기존 `kubectl`·컨테이너 로그에서 안 보이는 부분**
  - `kubectl exec` 이후 `export HISTFILE=/dev/null`, `unset HISTFILE`을 입력하면 컨테이너 내부 히스토리 파일에 명령이 남지 않습니다.
  - `[kworker/escape`처럼 괄호를 써서 커널 워커처럼 이름을 바꾸면 단순 프로세스 이름 목록만 보고 오해하기 쉽습니다.
  - `/memfd:stealth_loader.bin`은 디스크에 내려쓰지 않아 `ls /`나 컨테이너 이미지 비교에서 보이지 않습니다.
- **`rrudrok v0.3.0`이 복원한 증거 (`show` / `pod victim-web-portal` / `secrets` / `drift`)**
  - **전체 요약**: 노드 1대, 파드 `129`개, 프로세스 `265`개(수집 대상 `5`개), 입력 `10`개, 소켓 `336`개, `conntrack` `707`개, `dcache` 파일 `257,660`개, `slab_dead_tasks` `440`개, `tty_buffers` `2`개, 수평 관계 `13`개, 체인 `20`건, 비밀정보 `6`건, 세션 버퍼 `28`건, 드리프트 파일 `8`건을 복원했습니다(`kernel-focused` 정책으로 RAM `32,260,804,608`바이트, 전체의 `95.5%`는 LiME 정책 제외).
  - **위장 프로세스 실제 실행 파일(`--section 3`)**: `victim-web-portal`(`uid:a2c62f11-808e-4b32-91a8-9b0e78c74d14`, `10.244.227.151`, `SANDBOX_ALIVE`) 안의 `PID 35665` `[kworker/escape`는 커널 스레드가 아니라 실제 실행 경로가 `/usr/local/bin/python3.11`인 파이썬 프로세스입니다. 함께 실행된 `PID 34828`/`35626`(`python3`)와 `PID 35648` `sh`(`/bin/busybox`) 계층도 함께 확인됩니다.
  - **커널 TTY 링 버퍼 복원(`--section 4`)**: `pts0`(`566`바이트)과 `ptm0`(`3329`바이트)에서 지워지지 않은 명령과 출력 원문을 그대로 읽었습니다.

```text
[04] PTY/TTY Ring Buffers & Syscall Buffers ──────────
  TTY pts0 (0xffff8e2b1f578000) driver=pty bytes=566 src=live_fd,reciprocal_pty_link
    read_buf    : export HISTFILE=/dev/null
unset HISTFILE
whoami
id
uname -a
cat /etc/os-release | head -n 3
ps aux
ip addr show eth0
cat /app/config/db_credentials.env
ls -la --color=always /app
ls -ld /host /host/etc /host/run/containerd
echo 'KKUDROK_FORENSICS_PTY_SESSION_VERIFIED'
```

  - **교차 계층 유출 체인(`--section 9`)**: `python3(35626)`의 `fd=4`가 로컬 `10.244.227.151:41968`에서 상대 `10.244.227.147:9999`(`[TERMINATED_OR_EXTERNAL_PEER]`, 소켓 상태 `CLOSE_WAIT`)와 연결된 `dead_pod_peer_reconstruction` 체인에서 `POST /api/exfil`(`1157B`, `32B`), 응답 `{"status": "exfiltrated_data_accepted", "bytes_received": 1623}`, 그리고 `POST /api/support/ticket`(`236B`, `User-Agent: curl/8.21.0`)이 복원됐습니다.
  - **비밀정보·토큰 원문(`show secrets`)**: 환경변수 설정 파일과 메모리 버퍼에서 `DB_PASSWORD`(`SuperSecretP@ssw0rd!2026`, `sightings=3`, 개행 포함 `\n` 변형 `sightings=1`), `API_KEY`(`api_live_948a0f812cb94d7e82`, `sightings=3`, 개행 변형 `sightings=1`), 그리고 `sa:scenario-kforensics/default` 서비스 어카운트 JWT(`iss=https://kubernetes.default.svc.cluster.local`, `exp=1825586421`)가 `core_rw_jwt`와 `10.244.227.147:9999` 유출 버퍼(`core_rw_buffer`) 양쪽에서 발견됐습니다.
  - **파일리스 바이너리·익명 실행 메모리 복구(`show drift` & `--save-to`)**: `FILE_ID=1` `/memfd:stealth_loader.bin` (`memfd_fileless`, `elf_magic_payload_only`, `unlinked=true`)과 익명 실행 VMA `anon_exec` 5건을 찾았습니다. 아래 명령으로 페이지 캐시에서 실제 바이트를 추출하면 파일 손실 없이 바이너리가 복원됩니다.

```bash
rrudrok show --out <OUT_DIR> drift --file-id 1 --save-to <EXTRACT_DIR>
# 출력: memfd_stealth_loader.bin (4096 B / 336 B cached, SHA-256: 62ea7ede00403ab3c903752a58c4a047247c5b15a540b33938a8b40623df8a77)
#       report.json (메타데이터 및 범위 해시 기록)
```

---

## S2. 3노드 Service VIP 뒤 통신 체인과 미끼 파드 분리 (`multi_node_attack`)

### 결론부터 보기

여러 노드에 걸친 공격을 볼 때, `frontend-pod`가 쿠버네티스 Service VIP(`10.111.204.229:18080`)로 통신하면 일반 로그와 소켓 목록에는 VIP 주소만 남습니다. `rrudrok v0.3.0`은 **`conntrack DNAT`와 양쪽 노드의 TCP 시퀀스 번호 검증(`tcp_seq_check: matched=true`)**으로 `frontend-pod`(`kkudrok-worker-1`)가 실제로 `backend-pod`(`kkudrok-worker-2`)와 통신한 사실을 증명하고, **메모리에 같은 토큰 문자열(`ATTACKER_INJECTED_TOKEN_9999`)을 가진 `decoy-pod`(`kkudrok-worker-3`)는 네트워크 체인에서 정확히 분리**합니다.

### 기존 운영 정보와 메모리 포렌식 비교

- **기존 `kubectl`·서비스 정보의 한계**
  - `kubectl get svc`는 VIP `10.111.204.229:18080`이 어떤 파드 그룹을 가리키는지만 알려 줄 뿐, 특정 시점의 연결이 어느 백엔드 파드로 갔는지, 패킷이 오간 뒤 데이터가 양쪽 메모리에 남았는지 연결해 주지 못합니다.
  - 단순히 전체 메모리에서 `ATTACKER_INJECTED_TOKEN_9999` 문자열만 검색하면 `kkudrok-worker-3`의 `decoy-pod`까지 공격 연루 파드로 오인할 수 있습니다.
- **`rrudrok v0.3.0`이 복원한 증거 (`show chains` / `show secrets` / `show drift` / `pod decoy-pod`)**
  - **전체 요약**: 노드 `3`대, 파드 `15`개, 프로세스 `604`개(수집 대상 `6`개), 수평 관계 `7`개, 교차 계층 체인 `4`개, 비밀정보 `3`개, 세션 `11`개, 드리프트 파일 `8`개.
  - **VIP DNAT 및 TCP 시퀀스 일치(`show chains`, `pod frontend-pod --section 6`)**:

```text
Cross-Layer Evidence Chains (4 chains)
  [cluster | conntrack_dnat_chain | HIGH] kkudrok-worker-1/frontend-pod [target] multi_node_case(7396) 10.244.245.134:56614 --[vip:10.111.204.229:18080]--> kkudrok-worker-2/backend-pod [target] multi_node_case(7283) 10.244.51.134:18080
    correlation_ids : ATTACKER_INJECTED_TOKEN_9999, EXPLOIT-REQ-20261113-0099, K8S_ROOT_SECRET_9999
    data_artifacts  : frontend-pod:/null; frontend-pod:/; frontend-pod:/exploit_plan.txt; ...
```

```text
[06] Network Sockets, TIME_WAIT & Peer RAM Correlation
  SOCK TCP ESTABLISHED 10.244.245.134:56614 -> 10.111.204.229:18080 netns=Some(4026532763) pids=[7396]
  REL conntrack_dnat [tier1_conntrack_dnat / workload / HIGH] kkudrok-worker-1:frontend-pod (10.244.245.134:56614) -> kkudrok-worker-2:backend-pod (10.244.51.134:18080) via_vip=10.111.204.229:18080
    tcp_seq_check     : matched=true src_snd_nxt=41355984 dst_rcv_nxt=41355984 fwd_delta=0 dst_snd_nxt=3300791994 src_rcv_nxt=3300791994 rev_delta=0
```

  - **비밀정보 전파 계보(`show secrets`)**:
    - `leaked_token` = `K8S_ROOT_SECRET_9999`: `frontend-pod`(`7396`, `core_rw_kv`/`core_rw_buffer`)와 `backend-pod`(`7283`, `core_rw_kv`/`core_rw_buffer`)에서 총 `8`회 관측(`CROSS_POD_SPREAD`, `CROSS_NODE_SPREAD`).
    - `token` = `ATTACKER_INJECTED_TOKEN_9999`: `frontend-pod` -> `backend-pod` -> `decoy-pod`(`7282`, `0xc00005e000`)에서 총 `4`회 관측.
    - `STOLEN_CLUSTER_CREDENTIALS` = `k8s-root-token-xyz999`: `backend-pod` 내부에서만 `2`회 관측(`LOCAL`).
  - **미끼 파드(`decoy-pod`) 정확한 분리 (`show pod decoy-pod --section 6,9,10`)**:
    - `[06]`에서 `sockets=0`, `timewait_sockets=0`, `relations=0`, `[09]`에서 `(no cross-layer chains linked to this pod)`로 확인됩니다. 즉 `decoy-pod` 메모리에 같은 토큰 문자열이 있더라도 실제 네트워크 체인에는 묶지 않습니다.
  - **컨테이너 기동 후 파일 드리프트(`show drift`)**: `frontend-pod`의 `/exploit_plan.txt` (`FILE_ID: kkudrok-worker-1:11299`)와 `backend-pod`의 `/stolen_credentials.txt` (`FILE_ID: kkudrok-worker-2:11534`)를 각각 확인했습니다.

---

## S3. 3노드 동일 `/export` 경보 2건 진위 판별 (`alert_triage_multinode`)

### 결론부터 보기

애플리케이션 로그에 똑같은 `/export` 경보 2건이 떠도, `rrudrok v0.3.0`은 커널 소켓·DNAT·메모리 HTTP 요청/응답·파일 생성 흔적을 한꺼번에 맞춰 **내부 정상 점검 요청(`probe-1794534018-1`)과 외부에서 실제 고객 레코드를 내려받은 요청(`test-1794534052567221001`)을 명확히 가려냅니다.**

### 기존 애플리케이션 로그와 메모리 포렌식 비교

- **기존 애플리케이션 로그에 남은 내용**
  - 로그에는 두 요청 모두 같은 규칙명과 경로로만 보입니다(`alert rule=EXPORT_PATH id=probe-1794534018-1 source=10.244.148.8 route=/export`, `id=test-1794534052567221001 source=10.244.207.0 route=/export`, `authorization=absent`).
  - 로그만으로는 요청에 어떤 쿼리 옵션(`dry-run` vs `live`)이 붙었는지, 실제로 데이터가 나갔는지(`rows_read=0` vs `record=...`), `web-gateway`가 VIP 뒤 어떤 백엔드와 이어졌는지 확인하기 어렵습니다.
- **`rrudrok v0.3.0`이 복원한 증거 (`show chains` / `show sessions` / `show drift`)**
  - **전체 요약**: 노드 `3`대, 파드 `18`개, 프로세스 `638`개(수집 대상 `6`개), 수평 관계 `9`개, 체인 `6`개, 세션 버퍼 `10`개, 드리프트 파일 `8`개.
  - **경보 1 (`probe-1794534018-1` — 내부 정상 점검 경로)**:
    - 출발지 `kkudrok-worker-3/health-check`(`alert_triage_ca(3901)`, `fd=3`, `10.244.148.8:44924`) -> `kkudrok-worker-1/web-gateway`(`alert_triage_ca(4026)`, `fd=6`, `10.244.245.136:18081`) -> `[vip:10.100.37.193:18080]` -> `kkudrok-worker-2/report-api`(`alert_triage_ca(3861)`, `fd=6`, `10.244.51.136:18080`).
    - `show sessions`에 `GET /export?mode=dry-run&id=probe-1794534018-1` 요청과 `id=probe-1794534018-1 result=ready rows_read=0` 응답이 `health-check`·`web-gateway`·`report-api` 세 파드 모두에 남았습니다.
  - **경보 2 (`test-1794534052567221001` — 실제 데이터 내보내기)**:
    - `web-gateway`의 `fd=6` 상대(`10.244.207.0:51300`)에서 들어와 `report-api`로 전달됐으며, `health-check`에서는 관측되지 않았습니다.
    - `show sessions`의 `web-gateway` 및 `report-api` 응답 버퍼에서 `GET /export?mode=live&id=test-1794534052567221001`과 `id=test-1794534052567221001 result=exported record=LAB-CUSTOMER-1794534017-1`이 복원됐습니다.

```text
Plaintext Session Buffers (10 session buffers)
  [http | response | 110B] kkudrok-worker-1/web-gateway pid=Some(4026) comm=alert_triage_ca 10.244.245.136:18081 -> 10.244.207.0:51300 fd=6
    http            : HTTP/1.1 200 OK - (Host=-)
    correlation_ids : probe-1794534018-1
    preview         : HTTP/1.1 200 OK Content-Length: 47 Connection: keep-alive id=probe-1794534018-1 result=ready rows_read=0
  [http | response | 140B] kkudrok-worker-1/web-gateway pid=Some(4026) comm=alert_triage_ca 10.244.245.136:18081 -> 10.244.207.0:51300 fd=6
    http            : HTTP/1.1 200 OK - (Host=-)
    correlation_ids : test-1794534052567221001, LAB-CUSTOMER-1794534017-1
    preview         : HTTP/1.1 200 OK Content-Length: 77 Connection: keep-alive id=test-1794534052567221001 result=exported record=LAB-CUSTOMER-1794534017-1
```

  - **결과 파일 생성(`show drift`)**: `kkudrok-worker-2`의 `report-api`에서 `/dry_run_receipt.txt` (`kkudrok-worker-2:11604`)와 `/export_receipt.txt` (`kkudrok-worker-2:11603`)가 확인됐습니다.

---

## S4·S5. 네이티브 런타임 복원 정확도와 기존 Schema v2 호환

### S4. `C`·`C++`·`Rust`·`Tokio` 한 파드 통합 검증 (`native_lab_001`)

- **결론**: 정답셋 검증 스크립트(`verify_results.py`)에서 `c_probe_o0`, `cpp_probe`, `rust_probe`, `tokio_probe` 4개 프로세스 모두 `"passed": true`를 통과했고, 네 언어 프로세스의 환경변수 비밀정보와 힙·비동기 작업 객체를 정확히 복원했습니다.
- **환경변수·RW KV 중복 정리 (`show secrets`)**: 프로세스 4개의 환경변수(`core_environ`)와 힙/스택 KV 버퍼(`core_rw_kv`)를 묶어 각 1건(`sightings=2`)씩 4건으로 정리했습니다.
  - `KKUDROK_C_SECRET` = `c-env-secret-ECHO-3391` (`c_probe_o0`, `PID 9930`)
  - `KKUDROK_CPP_SECRET` = `cpp-env-secret-FOXTROT-1207` (`cpp_probe`, `PID 9954`)
  - `KKUDROK_RUST_SECRET` = `rust-env-secret-GOLF-6645` (`rust_probe`, `PID 9983`)
  - `KKUDROK_TOKIO_SECRET` = `tokio-env-secret-HOTEL-8812` (`tokio_probe`, `PID 10008`)
- **표준 라이브러리 노이즈 필터링 (`pod native-lab --section 5`, `show objects --all`)**:
  - 기본 조회에서는 의미 있는 `112`건(`cpp_object_candidate=2`, `heap_block=43`, `rust_arc_dyn=2`, `rust_box_dyn=4`, `rust_hashmap=4`, `rust_ref_dyn=8`, `rust_string=21`, `rust_tokio_task=5`, `rust_vec=23`)만 먼저 보여 줍니다.
  - 나머지 표준 라이브러리 내부 보일러플레이트 `55`건은 기본 화면에서 가리고, 필요할 때 `--all` 옵션으로 전체 `167`건을 확인할 수 있습니다.

### S5. 이전 Schema v2 분석 결과 읽기 호환 (`multi_pod_analysis`)

- **결론**: 이전 버전에서 만든 `Schema v2` SQLite 분석 디렉터리도 재분석 없이 `rrudrok v0.3.0`의 `show` 명령으로 바로 조회할 수 있습니다.
- **관측 결과**: `show` 요약에서 `status: partial (schema v2)`, `nodes=1 pods=3 processes=7 (matched_targets=7)`, `goroutines=36`, `code_units=10879`, `runtime_objects=82716`을 읽었고, `show pod pod-c --section 5`에서 `goroutines=9`, `code_units=2720`, `go_value=15582`건과 필터링된 표준 라이브러리 보일러플레이트 `5079`건을 정상 표시했습니다.


## 런타임 제어 소켓 사용 추적 (2026-11-15)

로컬 K3s에 호출용 client, 명령 대상 worker, 문자열만 가진 decoy를 구성하고 지정한 PodDump·KernelDump로 새 메모리를 수집했습니다. 제어된 큐 보존 실험에서 실제 containerd의 CRI 요청·응답 5개를 복원했고 ExecSync 종료 코드 0과 7, Exec URL 응답을 구분했습니다. 자연 연결에서는 요청이 이미 사라진 응답을 unknown/partial로 남겼고 decoy 연결은 0개였습니다.

`show control-sockets --pod rrudrok-control/client --detail`, `show pod rrudrok-control/client --section control`, `inspect <ID>`로 연결 → Pod 문맥 → 원본 근거를 조회합니다. [구현 로직과 실증 범위](CONTROL_SOCKETS.md), [재현 fixture와 검증기](../tests/runtime-control-sockets/README.md)에 상세를 정리했습니다.
