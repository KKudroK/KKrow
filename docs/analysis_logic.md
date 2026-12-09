# rrudrok 쿠버네티스 메모리 분석 로직

rrudrok은 파드 프로세스의 메모리(Core·manifest)와 노드 커널의 메모리(LiME·ISF)를 함께 읽습니다. 파드에 속한 프로세스와 그 프로그램이 사용한 파일·소켓을 연결합니다. 연결할 수 없는 메모리도 어디서 몇 바이트를 읽었는지 조회할 수 있습니다. [저장 구조와 관계](memory_inventory.md)

---

## 먼저 알아둘 기본 용어

- **파드(Pod)**: 쿠버네티스에서 하나 이상의 컨테이너를 묶어 실행하는 기본 단위입니다. 파드마다 고유한 식별자(`Pod UID`)와 가상 네트워크 공간(`netns`)이 있습니다.
- **노드(Node)**: 파드가 실제로 실행되는 리눅스 서버 한 대입니다. 여러 노드를 함께 분석하면 클러스터 전체 통신을 추적할 수 있습니다.
- **네임스페이스(Namespace)**: 리눅스 커널이 프로세스, 파일 시스템 경로, 네트워크 카드, 호스트 이름을 서로 격리하기 위해 나누는 울타리입니다.
- **파일 디스크립터(FD)**: 실행 중인 프로그램이 파일, 파이프, 네트워크 소켓을 열어 둔 뒤 식별할 때 쓰는 정수 번호입니다.
- **페이지 캐시(Page Cache)**: 리눅스 커널이 디스크나 메모리 파일(`/memfd:...`)의 내용을 빠르게 읽고 쓰려고 RAM에 올려 둔 복사본입니다.
- **SLAB 캐시**: 커널이 자주 만들고 지우는 작업 구조체(`task_struct`), 네임스페이스 프록시(`nsproxy`), 소켓 버퍼(`sk_buff`)를 모아 관리하는 커널 메모리 공간입니다.
- **고루틴(Goroutine)**: Go 프로그램 안에서 작업을 나누어 실행하는 가벼운 실행 단위입니다.
- **인증 태그(AEAD Tag)**: `AES-GCM`이나 `ChaCha20-Poly1305` 같은 암호 방식에서, 복호화한 내용이 올바른 키와 순서로 복원된 진짜 데이터인지 검증하는 128비트 확인 값입니다.

---

## 1. 입력 검증과 `analyze` / `show` 역할 분리 (`init`, `analyze`, `Schema v11`)

분석기는 노드와 부팅을 구분하고 같은 프로세스 실행에서 얻은 커널·런타임 기록을 연결합니다. `analyze`는 근거 바이트, 해석한 값, 확인된 관계를 `analysis.db`에 저장합니다. `show`는 저장된 결과를 조회합니다.

### 판독 순서와 조건
1. **클러스터 입력 확인**: `case.json` 또는 명령줄 옵션에서 노드별 `KernelDump` 폴더, 커널 심볼 파일(`ISF`), `PodDump` `manifest.json`, 코어 파일 폴더를 읽습니다. 같은 노드 이름이 겹치거나 `PodDump`에 적힌 노드 이름·부팅 식별자(`boot_id`)가 같은 노드의 `KernelDump`와 다르면 분석을 시작하지 않고 중단합니다.
2. **프로세스 실행 동일성 확인**: `PodDump`의 호스트 프로세스 번호(`PID`)만 비교하지 않고 **PID와 프로세스 시작 시각(`starttime_ticks`)을 함께 대조**해 커널의 `task_struct`와 연결합니다. 이미 종료되어 재사용된 PID에 잘못 귀속하지 않기 위한 기준입니다.
3. **공통 내부 재료 추출**: 커널 엔진은 프로세스, FD, 소켓, 주소 변환표(`conntrack`), 유닉스 제어 소켓, 네임스페이스·마운트 격리, 페이지 캐시, SLAB 잔존물, TTY 링 버퍼, 물리 메모리 내 K8s JSON·호스트 설정 잔존물을 읽습니다. 런타임 엔진은 코어 파일에서 Go·Rust·C·C++ 식별 및 변수·키·고루틴·요청 객체를 추출합니다.
4. 파드별 비교 자료(`pod_diff_profiles`), 타임라인(`timeline_events`), 파드 종합 결과(`pod_dossiers`), 여러 파드에서 발견된 같은 토큰과 파일 복구 근거를 저장합니다. 함수의 상세 기록, 파일 구간과 구조체의 바이트도 DB 안에서 열 수 있습니다.
5. 커널 자료형에서 읽은 필드와 원본 위치, Core에 기록된 스레드의 CPU 주소, 같은 프로세스의 Go 객체와 파일 번호에서 확인한 커널 자원을 저장합니다.

### 한계
- `KernelDump`와 각 `PodDump`, 그리고 클러스터 안의 여러 노드는 차례로 수집됩니다. 모든 노드를 같은 순간에 멈추고 찍은 원자적 스냅샷이 아니므로 수집 시작·끝 시각 차이를 결과에 남깁니다.
- `--verify-hashes` 옵션을 주지 않으면 전체 덤프 파일의 SHA-256 검증은 건너뜁니다.

---

## 2. 파드 인벤토리와 종료된 파드 복원 (`show summary`, `show nodes`, `show pods`)

살아 있는 파드뿐 아니라, 수집 시점에 이미 종료되었거나 OOM(메모리 부족)으로 강제 종료된 파드도 커널 잔존 자료를 합쳐 목록으로 복원합니다.

### 판독 순서
1. **실행 중인 파드**: 커널 프로세스의 `cgroup` 경로, 파드 샌드박스 기본 프로세스(`pause`), `netns`/`mntns` 번호, `PodDump` 매니페스트에서 파드 이름·네임스페이스·IP·컨테이너 ID를 모읍니다.
2. **종료된 파드 흔적 수집**: 커널 `SLAB`에 남은 종료 태스크(`slab_dead_tasks`)와 고아 네임스페이스(`nsproxy`), 열린 FD나 페이지 캐시 경로의 `/var/log/pods/...`·`/var/lib/kubelet/pods/...` 힌트, CRI 제어 소켓 큐에 남은 파드 생성/실행 정보, 커널 `printk` 로그의 `OOM killer`·`killed process` 기록을 모두 `Pod UID` 기준으로 합칩니다.
3. **샌드박스 상태 4단계 분류**:
   - `SANDBOX_ALIVE`: 파드 안에 살아 있는 프로세스가 확인된 상태입니다.
   - `SANDBOX_EMPTY_OR_RESTARTING`: `pause` 프로세스는 살아 있지만 작업 컨테이너 프로세스는 없고 종료 흔적이나 OOM 기록이 남은 상태입니다.
   - `SANDBOX_DEAD_RESIDUAL`: 살아 있는 프로세스 없이 SLAB 태스크·고아 네임스페이스·TTY/카빙 흔적이나 `netns` 흔적으로만 복원된 상태입니다.
   - `POLICY_BOUNDARY_ONLY`: 데몬 코어나 일반 메타데이터 단서만 존재하고 실제 파드 프로세스나 커널 실행 흔적은 확보하지 못한 경계 상태입니다.

### 한계
- `dead`나 `SANDBOX_DEAD_RESIDUAL` 표시는 커널에 파드 흔적이 남았다는 뜻이며, 파드가 언제 삭제되었는지 정확한 종료 시각을 확정하지는 못합니다.

---

## 3. 같은 역할 파드 레플리카 비교 (`show diff`)

직접 컨트롤러가 같은 활성 파드에서 기준 파드를 고르고 나머지 파드와의 차이를 기록합니다.

### 판독 순서
1. **워크로드 묶음 분류**: 수집된 Pod 객체의 UID, 이름, 네임스페이스를 파드 인벤토리와 대조합니다. 같은 네임스페이스에서 유일한 `controller: true` 참조가 같은 StatefulSet, ReplicaSet, DaemonSet 또는 ReplicationController UID를 가리키는 파드를 묶습니다. 같은 Deployment에서 만들어졌어도 직접 소유한 ReplicaSet이 다르면 별개로 분석합니다. 소유 관계가 누락되거나 충돌하는 파드는 비교 대상에서 제외합니다.
2. **기준 파드(`BASELINE`) 자동 선정**: 각 파드의 드리프트(`memfd_fileless`, `modified_exec_vma`, `identity_mismatch`, `host_socket_mount`, 암호화 파일), 토큰 불일치, `memfd:`/`shim` 실행 자식, 암호 관련 런타임 객체를 합산해 **이상 징후 점수가 가장 낮은 살아 있는 파드**를 기준선으로 고릅니다.
3. **잡음 제거와 차이 계산**:
   - **프로세스 및 경로 UID 충돌**: 프로세스 구성 차이를 비교할 때 정상적인 자기 자신의 파드 UID 경로(`.../pods/<own-uid>/...`)는 정규화해 같은 것으로 보고, 다른 파드의 UID 경로를 실행 파일로 쓰는 프로세스는 `process_path_uid_conflicts`로 따로 보고합니다.
   - **드리프트·네트워크·자격 증명·Go 객체 차이**: 실행 때마다 바뀌는 무작위 주소(ASLR) 접미사(`:0x...`)와 표준 라이브러리 내부 객체는 비교에서 제외하고, 실제 설정값(`AuthBypass` 등), 통신 상대, 토큰, 암호화 파일 차이만 보여 줍니다.

---

## 4. 파드 사이·노드 사이 통신 연결 (`show between`)

다중 노드 또는 단일 노드 안에서 어떤 파드가 누구와 통신하고 있는지 커널 네트워크 상태를 대조해 연결합니다.

### 판독 순서
1. **가상 대표 주소 변환(`conntrack`) 우선 매칭**: 쿠버네티스 파드가 `Service VIP`(ClusterIP)로 통신하면 커널 `conntrack` 테이블에 `원래 송신지 → VIP → 실제 목적지 파드 IP:포트(DNAT/SNAT)`가 기록됩니다. 이 변환 기록을 양쪽 노드의 소켓과 이어 `service_vip_dnat` 또는 `nat_snat_rewrite`로 연결합니다.
2. **직접 주소 쌍 및 닫히는 중인 소켓 연결**: NAT 변환이 없는 직접 통신은 양쪽 소켓의 `(IP, 포트)` 쌍 일치(`exact_5_tuple`)로 잇고, 한쪽이 막 닫힌 경우에는 `TIME_WAIT` 소켓까지 대조합니다.
3. **32비트 TCP 순서 번호 검증**: 양쪽 노드의 소켓에서 읽은 송신 다음 순서 번호(`snd_nxt`)와 수신 기대 순서 번호(`rcv_nxt`)를 비교해 64 MiB 창 안에서 앞뒤 방향이 일치하는지 확인합니다(`tcp_seq_check`).
4. **인프라 흐름 분리**: `kube-proxy`, `kubelet`, `coredns` 등 클러스터 기본 관리 통신(`cni_infra`)은 기본 화면에서 숨기고 개수만 남깁니다(`--all`로 조회 가능).

### 한계
- 수집된 노드 범위 밖의 외부 서버나 수집하지 않은 노드의 파드는 상대가 보이지 않으며, 연결이 관찰되지 않은 파드는 무해 판정이 아니라 `NO_CROSS_LINK`로 남습니다.

---

## 5. 교차 계층 증거 사슬 (`show chains`)

프로그램 메모리의 변수·고루틴이 어떤 커널 FD와 소켓을 거쳐 다른 파드나 파일로 이어지는지 한 줄의 체인으로 묶습니다.

### 주요 연결 규칙
- **런타임 핸들 승격**: Go 프로세스의 `.bss`/`.data` 전역 변수, 작은 힙 영역, 스택에서 `*os.File`→`os.file`→`Sysfd` 또는 `net.TCPConn`→`net.netFD`→`internal/poll.FD.Sysfd`를 추출해 커널의 열린 FD 번호와 연결합니다.
- **파드 내부 및 외부 통신 체인**: 같은 파드 안의 루프백 통신(`intra_pod_loopback`), 유닉스 소켓 통신(`intra_pod_unix`), 호스트 NAT를 거친 외부 유출 후보(`conntrack_snat_egress`), TLS ClientHello의 서버 이름(SNI)이 확인된 외부 연결(`tls_egress_chain`), 토큰 UID 불일치(`credential_pod_mismatch`)를 구분해 표시합니다.
- **CRI 실행 계보와 3단계 파일 피해 귀속(`cri_exec_chain`)**: `containerd-shim`이 실행한 자식 프로세스(`is_shim_exec_child`), 컨테이너 ID, `memfd` 자손 프로세스 계보를 잇고, 파드 내 피해 파일과의 관련성을 3단계로 나눕니다.
  1. `open_fd_or_inflight_syscall`: 현재 파일 FD를 열어 두고 있거나 관련 시스템 콜을 실행 중임.
  2. `closed_fd_runtime_object_ref`: 커널 FD는 이미 닫혔지만 프로그램 메모리의 `*os.File` 객체에 그 파일 경로가 남음.
  3. `co_located_in_pod_actor_unproven`: 같은 파드 안에서 피해 파일이 발견되었지만 직접적인 FD·객체 참조 근거는 없음.
- **권한과 실행 기록**. `privilege_escalation_chain`은 한 프로세스에서 실제 사용자 번호는 0보다 크고 유효 사용자 번호는 0(관리자)이거나, 일반 사용자 권한의 부모와 관리자 권한의 자식이 함께 관측된 경우를 보여 줍니다. 같은 프로세스 번호와 실행 식별자가 맞는 실행 메모리 이상만 함께 기록합니다. 이 정보로 권한을 얻은 방법까지 판정할 수는 없습니다.
- **서비스와 예약 작업**. `host_service_chain`은 실행 중인 서비스의 소속 경로와 실행 파일을 기록합니다. 설정 파일이 맞으면 그 근거도 붙입니다. `host_cron_chain`은 같은 부팅에서 cron이 계정과 명령을 남긴 기록, 또는 수집 순간 cron이 직접 실행 중인 자식 프로세스를 보여 줍니다. 계정과 명령 전체가 같은 예약 설정은 상세 조회에 파일과 줄 번호로 표시합니다. 설정이 여러 개면 모두 후보입니다. 명령의 종료 상태와 예약 설정의 작성자는 별도 기록이 필요합니다.
- **파드 소유 관계**. `show pods --controllers`는 메모리에서 찾은 관리 설정을 보여 줍니다. `k8s_controller_chain`은 같은 노드와 네임스페이스에서 고유 번호로 확인한 관리 기록을 따릅니다. 예를 들어 예약 설정(CronJob)이 만든 작업(Job)과 그 작업의 파드를 차례로 연결합니다. 서로 다른 관리자가 기록된 단계에서는 연결을 멈춥니다.
- **호스트 이미지 빌드**. `show chains --kind host_image_build_chain`은 해당 노드의 시스템 로그에서 Podman이 남긴 이미지 빌드 완료 기록을 보여 줍니다. 부팅 식별값과 로그를 연 프로세스를 확인하고, 완성한 이미지가 파드 실행 기록과 일치하면 파드도 표시합니다. 빌드 기록을 복원할 수 없으면 빌드 장소는 미확정입니다.
- **이미지 일치**. `runtime_image_match`는 파드가 사용한 이미지와 메모리에서 복원한 OCI 문서의 식별값이 일치한다는 뜻입니다. 이미지 목록은 manifest 식별값으로 비교합니다. 해시로 본문을 검증한 manifest에서는 설정 파일의 식별값도 비교할 수 있습니다. 소스 파일과 임시 아카이브는 `show drift`에서 조회합니다.
- **권한 설정과 닫힌 버퍼**. `rbac_binding_chain`은 권한 설정에 적힌 사용자·그룹·서비스 계정을 각각 보존합니다. 파드 설정이나 토큰에 적힌 고유 번호·네임스페이스·계정이 맞을 때 해당 파드를 붙입니다. 복구한 응답은 `show sessions`, SSH 공개키 조각은 `show drift`에서 확인합니다. 완전한 공개키는 전체 키의 해시로 비교하고, 잘린 조각에는 발견 주소를 남깁니다. 메모리에서 읽은 설정 문구는 파일 전체의 바이트 수나 해시를 계산하는 데 쓰지 않습니다.
- **요청한 계정**. `show chains --kind k8s_api_change`는 API 서버가 성공 응답을 남긴 컨트롤러·권한 설정의 생성 및 변경을 보여 줍니다. 요청한 계정과 대신 사용한 계정은 따로 기록합니다. 권한을 받은 계정은 기존 `rbac_binding_chain`에서 봅니다. 서버 모의 실행과 실패 요청은 제외합니다.
- **파일을 바꾼 프로그램**. `audited_file_change`는 Linux 감사 기록의 작업 번호와 대상 파일 기록이 맞을 때 파일 경로, 실행 파일, 당시 프로세스 번호와 권한을 보여 줍니다. 현재 호스트 서비스로 실행되는 auditd 및 K3s·kube-apiserver가 쓰기용으로 연 파일에서 복원한 기록을 사용합니다. `authorized_key_present`는 온전히 읽은 `.ssh/authorized_keys`의 줄과 공개키 지문을 보여 줍니다. 파일 생성, 특정 키를 추가한 사람, 그 키로 로그인한 사람은 각각 다른 근거가 필요합니다.

---

## 6. Go 서버 요청과 고루틴·소켓 연결 (`show requests`)

단순 문자열 검색 결과가 아니라, Go 프로그램의 메모리 구조로 현재 처리 중인 요청을 확인하고 고루틴·소켓·상대 파드에 연결합니다.

### 판독 순서
1. **Go 타입 정보로 현재 요청 선별**: 심볼을 지운 Go(`1.26`·`1.27`) 실행 파일에도 가비지 컬렉션용 타입 지도(`abi.Type`)가 읽기 전용 영역에 남습니다. 이를 이용해 `http.response.req`가 가리키는 요청 객체와 `http.response.conn`의 `curReq`가 **서로 같은 요청을 가리키는지** 검사합니다. 재사용된 연결에 남아 있던 예전 요청은 `not_current`로 분리해 현재 소켓에 연결하지 않습니다.
2. **고루틴 스택 참조 좁히기**: 사용 중인 고루틴 스택 범위(`[sp, hi)`) 안에서 해당 요청 주소와 응답 주소가 함께 발견되고, 여러 고루틴이 아닌 **단 하나의 고루틴**으로 좁혀질 때만 고루틴 번호를 붙입니다.
3. **커널 소켓 및 상대 파드 확인**: Go 연결 내부의 `Sysfd`와 프로세스 `(PID, starttime_ticks)`로 커널 소켓을 찾고, 로컬·상대 IP와 포트, `Request.RemoteAddr`이 모두 맞는지 확인합니다. 반대 소켓 소유자가 단일 파드 UID로 특정되면 상대 파드를 함께 표시합니다.

### 한계
- 현재 `show requests`의 `response.req == conn.curReq` 엄격 검증은 평문 HTTP/1 서버 요청을 기준으로 동작하며, Go HTTP/2·gRPC 스트림 관찰 결과와 구분해 표시합니다.

---

## 7. 평문 세션과 태그 검증 TLS/AEAD 복호화 (`show sessions`)

네트워크 통신 내용과 프로세스 메모리 버퍼를 복원하되, 암호화 통신은 **128비트 인증 태그 검증을 통과한 평문만** 출력합니다.

### 복호화 판독 원리
1. **런타임 키·암호 상태 추출**:
   - **Go**: `crypto/tls.Conn`의 수신/송신 상태(`halfConn`)에서 `AES-128/256-GCM` 또는 `ChaCha20-Poly1305` 키·고정 IV·순서 번호(`seq`)와 미처리 버퍼(`rawInput`/`input`)를 읽습니다.
   - **Rust / C·C++ / 커널**: `rustls`, `OpenSSL 3`, 리눅스 커널 `kTLS`(`tls_context`) 구조체 및 쓰기 가능 메모리의 AES 라운드 키 스케줄(후미 라운드 키 역추적 포함)·ChaCha20 상태 블록을 탐색합니다.
2. **커널 소켓 대기열 결합**: 커널의 일반 수신/송신 큐(`sk_receive_queue`, `sk_write_queue`)뿐 아니라 TCP 재전송 큐(`tsorted_sent_queue`), 비순차 큐(`out_of_order_queue`), 백로그(`sk_backlog`), 해제된 SLAB `sk_buff` 조각까지 수집해 대칭 키와 대조합니다.
3. **단일 파드/노드 간 대칭 AEAD 프레임(`--protocol aead`)**: 파드 내부 파이프·소켓·다중 노드 통신 프레임에 쓰인 대칭 AEAD 암호문도 메모리에서 찾은 키로 복호화하며, 상대 노드 파드가 가진 키와 결합해 복원한 경우 `cross_node_peer_key` 근거를 함께 남깁니다.
4. **엄격 검증 원칙**: 128비트 GCM 또는 Poly1305 인증 태그가 일치해 변조나 오탐이 아님이 증명된 경우(`tag=VERIFIED (128-bit)`)에만 평문을 출력합니다. 이미 애플리케이션이 읽고 버퍼를 덮어쓴 과거 통신은 복구할 수 없습니다.

---

## 8. 컨테이너 런타임 제어 소켓 추적 (`show control-sockets`)

커널의 유닉스 소켓 연결과 `containerd` 호스트 데몬 메모리를 결합해 컨테이너 안에서 명령 실행(`ExecSync`, `Exec`, `Attach` 등)을 요청한 주체와 실행 결과를 복원합니다.

### 2단계 복원 원리
1. **커널 유닉스 소켓 큐 복원**: 커널 FD와 유닉스 소켓 `peer` 연결을 따라 최대 2단계(`hop`)까지 짝을 찾고, 수신 큐에 남은 미소비 HTTP/2·HPACK 헤더·gRPC protobuf 바이트에서 CRI v1 요청(`RunPodSandbox`, `CreateContainer`, `ExecSync` 등)과 응답(`grpc_status`, `exit_code`)을 해석합니다.
2. **큐가 비어 있을 때 `containerd` 고루틴 추론(`--daemon-core` 또는 커널 상주 VMA)**: 수신 큐가 이미 비워진 경우, 호스트 `containerd` Go 프로세스 메모리에서 `ExecSync` 서버 고루틴의 `_func` GC 스택맵·생존 힙(`mspan`)과 `http2Server.activeStreams`를 읽어 3단계로 나눕니다.
   - **1단계(`tier1_residual_object_only`)**: 힙에 남은 요청 객체만 보이면 발신자·자식을 연결하지 않고 `LOW`로 둡니다.
   - **2단계(`tier2_active_server_call`)**: 활성 `ExecSync` 고루틴 스택은 확인됐지만, 발신자가 `kubelet`/`k3s`이거나(`host_kubelet`) 공유 FD로 발신자를 하나로 좁힐 수 없거나(`sender_ambiguous`) 동시 실행 자식이 여러 개(`ambiguous_concurrent_exec`)이면 연결을 보류합니다.
   - **3단계(`tier3_inferred_exec_chain`)**: 활성 `ExecSync` 고루틴, 양방향 단일 피어 파드, 일치하는 유일한 `containerd-shim` 자식이 모두 맞을 때만 `MEDIUM` 신뢰도로 연결합니다.

---

## 9. ServiceAccount 토큰 오용과 K8s API 호출 추적 (`show secrets`)

파드와 프로세스 메모리에서 쿠버네티스 `ServiceAccount` JWT 토큰과 비밀 값을 찾아, 원래 주인이 아닌 파드나 노드로 토큰이 유출되었는지 판별합니다.

### 판독 순서
1. **전체 토큰 식별과 후보 분리**: Go 문자열, 완전한 `Authorization` 헤더, 환경변수, 복원한 토큰 파일처럼 바이트 경계가 명확한 데이터에서 전체 토큰을 추출하고 **전체 바이트의 SHA-256 해시**로 식별자를 만듭니다. 앞뒤가 잘린 정규식 문자열 후보는 `k8s_sa_jwt_candidate`로 분리해 확정 불일치 판정에 섞지 않습니다.
2. **소유 파드 불일치 및 확산 판정**: JWT payload 안의 `bound pod_uid`와 토큰이 실제로 발견된 파드 UID가 다르면 `TOKEN_POD_UID_MISMATCH`를 표시하고, 여러 파드나 여러 노드에서 같은 토큰이 나오면 `CROSS_POD_SPREAD`·`CROSS_NODE_SPREAD`로 집계합니다.
3. **K8s API 요청·응답 연결(`--detail`)**: Go `http.Request` 객체의 `Authorization` 헤더와 URL(`/api/...`, `/apis/...`)에서 대상 그룹·버전·네임스페이스·리소스·동작을 읽고, `http.Response.Request` 포인터가 해당 요청 주소를 가리킬 때만 응답 HTTP 상태 코드(`200`, `403`, `401` 등)를 연결합니다.

---

## 10. 호스트 격리 공유 상태와 접근 경로 (`show share-host`)

컨테이너가 호스트 자원을 얼마나 공유하고 있으며 어떤 호스트 파일·소켓·장치에 닿아 있는지 커널 구조체를 직접 읽어 판단합니다.

### 판독 순서
1. **네임스페이스 및 권한 비교(`--kind sharing`)**: 호스트 `PID 1`의 초기 네임스페이스 객체·inode를 기준으로 각 태스크의 `pid`, `pid_for_children`, `mount`, `network`, `ipc`, `uts`, `user` 네임스페이스가 호스트와 같은지(`host_shared`) 분리되었는지(`distinct`) 비교합니다. 커널 `ISF`의 익명 구조체/유니온 멤버까지 해석해 리눅스 `capabilities` 비트, `seccomp` 모드, `no_new_privs` 플래그를 읽고, 실제 `uid`와 유효 `euid`가 다르면(`uid != euid`) 커널 자격 증명과 네임스페이스 매핑을 함께 표시합니다.
2. **호스트 경로 및 FD 접근 추적(`--kind access`)**: 태스크의 마운트 네임스페이스와 `(vfsmount, dentry)` 부모 연결을 거슬러 올라가, `chroot`나 상위 마운트 가림(`overmount`)을 고려한 실제 호스트 경로를 계산합니다. 열린 FD의 읽기/쓰기/O_PATH 모드를 구분해 보존하며, 마운트나 FD 보유 사실만으로 완료된 파일 입출력이나 보안 정책(LSM·ACL) 전체 우회를 단정하지 않습니다.

---

## 11. 컨테이너 변조, 메모리 파일 복구와 파일 복호화 (`show drift [--save-to]`)

컨테이너 시작 뒤 생긴 파일리스 실행 흔적, 호스트 지속성/빌드 잔존물, 변조 의심 파일을 찾고, 복구한 바이트를 저장하거나 암호화된 피해 파일을 복호화합니다.

### 탐지 및 복구 원리
1. **드리프트 종류 분류**:
   - `memfd_fileless`: 디스크 경로 없이 `/memfd:...`에서 실행되거나 페이지 캐시에 남은 ELF 바이너리.
   - `identity_mismatch`: `containerd-shim` 자식 프로세스 또는 `comm`/`argv`/`exe`가 위장되었거나 실행 파일 연결이 끊긴 경우.
   - `host_socket_mount`: 파드 자신의 기본 `kubelet` 볼륨 경로를 제외하고 `/var/run/containerd/containerd.sock` 등 호스트 런타임 소켓이나 타 파드 경로가 마운트된 경우.
   - `host_persistence_config`: `/etc/systemd/system/` 유닛, `/etc/cron.d/`·`crontab` 예약 작업, `.ssh/authorized_keys` 등 호스트 지속성·계정 설정 파일과 물리 메모리에서 복원한 설정 조각.
   - `host_build_artifact`: `/tmp`·`/var/tmp` 등에 남은 소스 코드(`.go`, `go.mod`, `Dockerfile`)·빌드 설정 후보. 같은 경로에서 찾은 압축 파일은 `temporary_archive`로 따로 표시합니다.
   - `modified_exec_vma`: 파일 백업이 없는 익명 실행 메모리(`anon_exec`) 등 실행 메모리 이상.
   - `unlinked_artifact` / `writable_container_artifact`: 삭제되었지만 열려 있는 파일 또는 컨테이너 내 쓰기 가능 경로의 파일.
2. **하이브리드 ELF64 복원과 무원본 파일 추출(`--save-to`)**: 커널 페이지 캐시에서 얻은 조각과 `PodDump`의 읽기 전용·실행 매핑(`!PF_W && PF_R`)에서 얻은 조각을 파일 오프셋 기준으로 합칩니다. 실행 중 바뀌는 쓰기 가능(`rw-p`) COW 세그먼트는 섞지 않고 제외 목록에 남기며, 누락된 바이트(`missing_bytes`)가 0일 때만 전체 파일 `sha256`을 기록합니다. 파일을 내보낼 때는 DB에 저장된 조각과 위치를 사용합니다. 확보하지 못한 구간은 복구 보고서에 남깁니다. [복구 조건](recovery_and_views.md)
3. **암호화된 컨테이너 파일 복호화**: 프로세스 메모리에서 복구한 AES 키 스케줄·IV, ChaCha20/Salsa20 상태, Go `crypto/cipher` 문맥, OpenSSL 비밀번호 파생 키를 같은 파드의 페이지 캐시·코어 파일 조각에 대입합니다. AEAD 암호(`AES-GCM`, `ChaCha20/XChaCha20-Poly1305`, `XSalsa20-Poly1305`, `Fernet`)는 128비트 인증 태그가 맞을 때, 비AEAD 암호(`AES-CBC/CTR/CFB/OFB/ECB`, `Salsa20`, OpenSSL `Salted__`)는 복호화 결과 구조·시그니처 검증을 통과할 때만 평문을 표시합니다.

---

## 12. 시계 기준을 분리한 타임라인과 파드 종합 보고서 (`show timeline`, `show pod`)

### 타임라인 시계 분리 원칙 (`show timeline`)
- **`KERN_BOOT_NS`**: 노드가 부팅된 뒤 흐른 나노초(`task_struct.start_boottime` 100Hz 틱 및 `printk` 타임스탬프)입니다. 같은 노드 안에서만 순서를 비교하며, 파드 샌드박스(`pause`) 시작 대비 몇 초 뒤 실행되었는지(`+Δs after sandbox`), `shim` 자식 실행, SLAB에 남은 종료 프로세스의 **시작 시각**을 순서대로 배치합니다.
- **`CAPTURE_UTC`**: 수집 도구가 기록한 실제 수집 시작·종료 시각입니다.
- **`UNKNOWN_TIME`**: 시작 시각이 지워진 SLAB 태스크와 시각 근거 없는 종료 파드 잔존물은 메모리 주소를 시간으로 오인하지 않도록 별도 영역으로 분리합니다.

### 파드 종합 보고서 10개 섹션 (`show pod`)
첫 화면은 파드별 요약입니다. `--section`으로 아래 항목을 엽니다. `[01]` 수집 경계 → `[02]` 컨테이너 프로세스·대화형 TTY → `[03]` 파드 간 통신 → `[04]` 교차 계층 체인 → `[05]` 시크릿·SA 토큰·API 호출 → `[06]` 복원 세션·요청 → `[07]` 컨테이너 드리프트·파일 복구/복호화 → `[08]` CRI 제어 소켓 → `[09]` 호스트 격리·접근 → `[10]` 증거 경계·한계 순서로 묶어 보여 줍니다.
