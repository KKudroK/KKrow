# 컨테이너 격리 경계와 호스트 접근 분석 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** 수집된 메모리에서 Pod에 속한 태스크의 격리 상태, 호스트 자원이 연결된 경로, FD 보유 및 잔존 제어 요청을 구분하여 조사자가 호스트 영향 범위를 판단할 수 있게 한다.

**Architecture:** KernelDump와 일치하는 ISF에서 호스트 기준 객체와 대상 태스크의 namespace·credential·mount·file 객체를 복원한다. 구조를 읽는 커널 계층, 관측 사실을 비교하는 순수 모델, Pod 및 기존 제어 소켓 근거를 연결하는 저장 계층을 분리한다. 먼저 격리 상태 조회를 출시하고, 마운트 및 FD 관계 조회와 제어 소켓 연계를 차례로 추가한다.

**Tech Stack:** 기존 Rust 2021 / MSRV 1.85, ISF, serde, rusqlite, SHA-256, JSONL/BinPack. 새 외부 의존성을 기본 요구사항으로 추가하지 않는다.

**Spec:** 별도의 승인된 설계는 없다. 이 문서의 Requirements, Evidence Contract, Interfaces, Validation을 함께 제공하는 개발 계획 초안이다. API·CLI·스키마 이름은 구현 제안이다.

**Original status:** 2026-11-15 계획 작성. 확인 기준은 `feat/runtime-control-sockets`, HEAD `c76a10863912621e7a0146720e6e8c8816061a41`, rrudrok 0.4.0이다. 이번 요청에서는 계획 문서만 추가하며 제품 코드 변경, 새 수집 실험, commit/push, Figma 변경은 수행하지 않는다.

**Execution update:** 후속 사용자 지시에 따라 2026-11-15 구현과 로컬 K8s 수집 검증을 완료했다. `share-host`, `host-access`, Pod section 14/15, inspect와 schema 6 저장/다중 노드 병합을 추가했다. 전체 테스트 133개, Clippy, MSRV 1.85, formatting을 통과했다. 실수집은 주 실험 8개 Pod/18개 태스크와 보강 실험 2개 Pod/4개 태스크이며, 지정 PodDump·KernelDump를 사용했다. 독립 `/proc` oracle과 namespace108건·자격/제약72건 및 FD 경로를 비교하고 기존 대표5개 테이블의 의미 결과가 동일함을 확인했다. overmount/chroot/빈 조회/완전성/근거 누락 검수 사항을 수정했고 독립 재검수를 통과했다. Figma의 기존12장을 보존하고 로직5장·검증 출력 재구성 터미널 이미지3장을 추가했다. `docs/ISOLATION_HOST_ACCESS.md`, `tests/isolation-host-access/README.md`, `outputs/isolation-host-access-lab/verification.json`과 `review.md`가 최종 범위와 한계의 기준이다. PodDump 내장 provenance의 `src/main.rs` hash 불일치는 README에 명시했다. 변경은 `feat/container-host-access` 브랜치에 보존하며 commit/push/main 병합은 수행하지 않았다.

## Global Constraints

- 기본 입력은 지정된 KernelDump와 일치하는 ISF이다. PodDump manifest/core는 Pod 및 프로세스 귀속을 보강한다. Kubernetes API, eBPF, audit 로그, Pod YAML을 새 필수 입력으로 만들지 않는다.
- 대상은 Linux namespace 기반 컨테이너이다. Kata 등 별도 guest kernel을 쓰는 런타임에 호스트 커널의 namespace 분석 결과를 그대로 적용하지 않는다.
- 현재 상태와 과거 행위, 요청된 설정과 적용된 상태, 자원 노출과 실제 사용을 별도 필드로 표현한다. 자동 `escaped=true`, 단일 보안 점수, 공격 성공 판정을 제공하지 않는다.
- 원본 덤프와 기존 결과 디렉터리는 읽기 전용으로 보존한다. 새 schema v6 결과는 새 출력 디렉터리에 생성하고, 기존 v2/v4/v5 결과에서 새 기능은 이유가 있는 `unavailable`로 반환한다.
- 주소 비교와 관계 생성은 동일 capture/node/boot 범위 안에서만 수행한다. PID, namespace inode 번호, mount ID, 파일 경로만으로 다른 범위의 객체를 합치지 않는다.
- 누락 메모리, 지원하지 않는 ISF, 잘린 순회, 상충하는 값은 `unknown` 또는 `partial`이다. 읽기 실패를 0, false, 빈 capability, 격리됨으로 바꾸지 않는다.
- 기존 `show pod --section boundary`는 수집 범위·시점 설명이다. 기존 cross-node `isolation_status`도 통신 관계 격리 상태이므로 이번 기능의 보안 상태로 재해석하지 않는다.
- 기존 namespace·FD·VFS·control 출력의 의미를 유지한다. 새 마운트 경로 복원기는 기존 dentry 경로 함수 옆에 추가하고, 기존 경로 전면 교체는 별도 회귀 검증을 거친다.
- 일반 조회는 요약을, `--detail`/`inspect`는 객체 경로·근거·누락 이유를 제공한다. 경로와 이름의 제어문자는 escape하고 JSON에는 원래 바이트 표현을 보존한다.
- 구현 단계에서는 관련 검증과 Ponytail 코드 검수를 수행한다. Git 작업은 그 시점의 사용자 지시에 따르며 main에 자동 병합하지 않는다.

## Review Focus

1. 컨테이너 내부 UID 0, 자식 user namespace의 capability, `pid_ns_for_children`: 호스트 권한 또는 현재 PID namespace로 잘못 해석하지 않는다. Task 2의 테스트로 고정한다.
2. bind mount, 서로 같은 경로 문자열, overlay, 정상 Pod 볼륨, read-only 부모의 writable 하위 mount: 실제 mount/dentry 관계와 해당 mount의 상태를 확인한다. Task 4의 테스트로 고정한다.
3. 스레드별 다른 namespace/cred, FD 상속, `O_PATH`, namespace FD 보유: Pod 전체의 동일 상태나 실제 사용자를 단정하지 않는다. Task 2·4·6에서 검증한다.
4. 호스트 기준 누락, 수집 중 객체 변화, 주소 재사용, 순환 목록, 읽기 실패: 안전함이나 접근 없음으로 바꾸지 않고 누락 위치와 예산 중단을 남긴다. Task 1·2·4에서 검증한다.
5. 다른 노드·수집의 같은 주소, 같은 이름으로 재생성된 Pod, 구버전 DB, 범위 제한 조회: 결과가 섞이거나 빈 결과가 정상 판정처럼 보이지 않게 한다. Task 3·5·7에서 검증한다.

## Requirements

### 1. K8s 환경 특성과 분석 목적

| 환경 특성 | 조사자가 확인할 질문 | 구현할 관측 |
|---|---|---|
| 같은 노드의 일반 Linux 컨테이너가 커널을 공유하고 namespace로 실행 환경을 나눔 | 이 태스크는 호스트와 어느 namespace를 공유하는가? | PID·mount·network·user·IPC·UTS namespace의 객체 비교 |
| Pod 내부에서도 namespace 공유 범위와 프로세스별 실행 상태가 다를 수 있음 | 같은 Pod의 모든 프로세스·스레드가 같은 경계를 쓰는가? | 태스크 단위 복원, container/Pod 단위 집계, 차이가 있으면 mixed |
| user namespace, capability, seccomp 등 여러 장치가 권한을 제약함 | 이 태스크의 자격과 제약은 무엇이며 어느 범위에 적용되는가? | credential, capability 집합과 user namespace, seccomp mode, no_new_privs |
| 노드의 파일·디렉터리·소켓을 Pod에 마운트할 수 있음 | 컨테이너 경로가 어떤 호스트 객체에 연결되는가? | mount-aware 경로와 호스트 기준 경로의 대응, mount flag |
| 상속되거나 전달된 FD로 자원을 참조할 수 있음 | 현재 어떤 호스트 자원 참조가 남아 있는가? | task → files → FD → file → mount/dentry/inode 관계 |
| 런타임 소켓은 컨테이너 관리 API로 연결됨 | 노출·연결·잔존 CRI 요청 중 어디까지 근거가 있는가? | 기존 control connection/call ID를 관련 자원과 연결 |
| Pod 교체와 비원자적 메모리 수집으로 식별·시점이 어긋날 수 있음 | 어느 Pod 인스턴스와 수집 범위에 대한 결론인가? | Pod UID, container ID, scoped task identity, 수집 구간과 누락 이유 |

호스트 경로를 Pod에 연결하는 것은 정상 관리 기능에도 쓰인다. 따라서 결과는 설정의 적절성이나 침해 여부를 자동 판단하는 정책 검사기가 아니라, 관측된 경계와 참조 관계를 설명하는 조사 기능이다. hostPath의 파일·런타임 소켓 노출 의미는 [Kubernetes volumes](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath), namespace 기반 런타임과 user namespace의 권한 범위는 [Kubernetes user namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)를 기준으로 한다.

### 2. 현재 코드에서 재사용할 부분과 부족한 부분

| 현재 코드 | 재사용 | 이번 기능의 보완 |
|---|---|---|
| `crates/rrudrok-kernel/src/processes.rs` | task 목록, cgroup, Pod/container ID, FD, 일부 thread 정보 | 현재 `ProcessRecord`는 netns/mntns 번호 및 UTS 이름만 제공. 나머지 namespace와 credential, 스레드별 상태를 엄격하게 복원 |
| 같은 파일의 `collect_process_fds` | FD → file/inode/socket 식별자 | f_path의 mount/dentry, f_mode/f_flags와 읽기 상태를 별도 새 레코드에 보존 |
| 같은 파일의 `resolve_dentry_path` | dentry 부모 순회 | 현재 `mnt_va`를 사용하지 않는다. bind mount 및 프로세스 root를 처리하는 새 경로 복원기 필요 |
| `crates/rrudrok-kernel/src/dcache.rs` | inode/superblock/cache 객체 | 같은 inode·superblock만으로 호스트 경로 노출을 판정하지 않음 |
| `crates/rrudrok-kernel/src/control_socket.rs` | host daemon 후보, peer, FD holder, 잔존 CRI | 정확한 socket/holder 근거로 연결. FD holder와 sender 구분 유지 |
| `crates/rrudrok-core/src/control_protocol/cri*.rs` | 요청 내 privileged·run_as·readonly_rootfs·no_new_privs 일부 필드 | 요청 설정으로만 표시. 실행 중인 커널 상태의 대체 자료로 사용하지 않음 |
| `crates/rrudrok-core/src/elf_core.rs` | PodManifestLoaded/PodTarget의 PID·starttime·Pod UID·core 정보 | 현재 manifest 모델에 securityContext/uid_map/mountinfo 상태가 없음. 읽은 적 없는 설정을 추정하지 않음 |
| `crates/rrudrok-storage/src/{writer,reader,cluster}.rs` | Pod inventory, record_refs, 상세 JSONL, 다중 노드 DB | 새 기능의 capture별 상태·필터·구버전 fallback 추가 |

확인한 Linux 6.8.0-142 ISF에는 task/nsproxy/cred/pid/user_namespace/mount/vfsmount/fs_struct/file/seccomp 및 주요 init symbol이 있다. **구조 정의가 있다는 사실은 해당 객체 페이지가 수집되었다는 뜻이 아니다.** 첫 작업은 실제 덤프에서 필드별 복원 가능성을 확인하는 것이다. `mnt_namespace.list` 같은 특정 필드를 가정하지 않는다. 확인한 ISF는 `mnt_namespace.root`와 mount 자식 관계를 제공한다.

초기 실수집 검증 기준은 기존 Linux 6.8.0-142 x86-64 환경이다. 다른 kernel/architecture에서도 ISF만 있다는 이유로 전체 지원을 선언하지 않으며, 상수·union·비트 표현을 검증하지 못한 항목은 unsupported로 남긴다. 분석기 자체의 기존 macOS/Linux/Windows 실행 경로는 유지한다.

### 3. 대안과 권고 범위

| 접근 | 장점 | 한계 | 결정 제안 |
|---|---|---|---|
| Pod spec/securityContext 검사 | 선언된 의도를 비교하기 쉬움 | 현재 입력에 없고 실제 적용 상태나 사용을 설명하지 못함 | 후속 선택 입력 |
| 커널 구조와 Pod 식별, 기존 제어 소켓 근거 결합 | 현재 분석기와 수집기를 활용하고 사후 조사에 적합 | 남아 있는 객체와 수집 범위에 종속됨 | 이번 개발의 중심 |
| audit/eBPF 및 라이브 API 결합 | 시간 순서와 완료된 작업을 보강 가능 | 새 수집·운영 계약 필요 | 별도 후속 계획 |

출시는 세 단계로 나눈다. **M1 격리 상태 조회**는 Task 1~3, **M2 호스트 자원 경로·FD 조회**는 Task 4~5, **M3 기존 control 근거 연계와 통합 검증**은 Task 6~7이다. 각 단계가 독립적으로 조회 가능한 결과를 만든다.

첫 버전에서 제외할 범위: SELinux/AppArmor 정책 전체 평가, seccomp BPF 허용 syscall 목록 복원, cgroup device 정책의 완전한 접근 허용 판정, 모든 파일의 ACL·LSM·idmapped mount 권한 계산, namespace 전환의 과거 시계열, exploit 탐지·재현, Windows HostProcess 및 VM 기반 컨테이너 내부 분석.

## Evidence Contract

### 4. 서로 독립적인 관측

| 차원 | 값/근거 | 의미와 제한 |
|---|---|---|
| namespace 비교 | `host_shared`, `distinct`, `unknown`; 집계 `mixed` | 동일 호스트 기준 객체를 공유하는지 설명. distinct는 전체 보안 보장을 뜻하지 않음 |
| 권한 상태 | kernel UID/GID, user namespace, capability masks, seccomp mode, no_new_privs | 적용 중인 개별 상태. 단일 `privileged` boolean을 합성하지 않음 |
| 자원 경로 | `host_path_mapped`, `unresolved`, host/object/path 근거 | 현재 mount 그래프에서 호스트 자원과 연결됨. 실제 접근 허용·사용 성공은 별도 |
| 자원 참조 | `fd_held`, FD mode, object ID | 수집 때 해당 태스크의 FD table에 참조가 있음. 직접 open했는지, 상속·전달받았는지는 모를 수 있음 |
| 잔존 제어 근거 | `control_peer_observed`, `cri_request_retained`, `cri_response_retained` | 기존 연결·호출 레코드의 의미를 유지. 요청 누락·응답만 잔존도 표현 |
| 읽기 상태 | `observed`, `unavailable`, `unsupported`, `inconsistent`, `budget_exceeded` | 필드별 상태. 정상값 0/false와 미복원을 구분 |

이 값들을 일렬의 성공 단계로 승격하지 않는다. 응답만 남는 경우, mount는 없어졌지만 열린 FD가 남는 경우, FD만 전달받은 경우를 그대로 표현한다. 반환 syscall 결과가 없는 현재 syscall 상태는 `operation_inflight`로만 표시할 수 있으며, 첫 버전의 새로운 행위 판정 근거로 쓰지 않는다.

### 5. 호스트 기준과 태스크 식별

- `init_pid_ns`, `init_user_ns`, `init_nsproxy` 등 일치하는 symbol/ISF로 초기 namespace를 읽는다. 호스트 PID 1 후보를 사용할 때는 전역 PID와 active PID namespace level 0을 검증한다. 프로세스 이름 또는 컨테이너 내부 PID 1만으로 정하지 않는다.
- 호스트 경로 기준은 검증한 호스트 태스크의 `fs.root`와 mount namespace를 함께 기록한다. 초기 namespace 기준과 호스트 PID 1의 현재 기준이 다르면 둘을 보존하고 어떤 기준과 비교했는지 표시한다. 모순을 숨기고 하나를 고르지 않는다.
- namespace 객체 주소·종류·ns_common.inum과 읽기 근거를 함께 저장한다. inum만 같으면 자동 병합하지 않는다. 기준이나 대상 객체가 불완전하면 해당 비교는 unknown이다.
- 태스크 ID는 scope + task_address + host TID + 읽힌 starttime으로 생성한다. 기존 `pid:starttime`은 호환 연결 키로만 사용하고, starttime 누락을 0으로 채운 값은 식별 확정 근거로 쓰지 않는다.
- 태스크별 nsproxy/cred/files/fs를 읽고 공유 객체는 캐시한다. 동일 tgid의 스레드도 다른 상태일 수 있다. Pod 요약은 관측된 태스크 집합과 탐색 범위를 밝히고, 제한된 일부만 관측했으면 전체 Pod 상태를 확정하지 않는다.
- capture ID·node·boot 값이 부족한 경우 입력 식별 범위를 보존하고 교차 입력 조인을 차단한다. 새 기능 때문에 기존 control ID 생성 규칙을 변경하지 않는다.

### 6. Namespace와 credential 복원

- active PID namespace: `task.thread_pid → pid.level → pid.numbers[level].ns`. `nsproxy.pid_ns_for_children`는 별도 정보이며 현재 소속을 대신하지 않는다. 이 구분은 [Linux 6.8 pid.h](https://github.com/torvalds/linux/blob/v6.8/include/linux/pid.h)의 구조와 `ns_of_pid`를 따른다.
- mount/network/IPC/UTS: nsproxy의 해당 객체. UTS nodename 문자열이 같다는 이유로 공유라고 판정하지 않는다.
- user namespace: `task.cred.user_ns`. `cred`와 `real_cred`의 주소 및 차이를 보존하되 현재 접근 자격은 읽은 `cred` 기준으로 설명한다.
- uid/euid/fsuid/gid/egid/fsgid는 kernel kuid/kgid로 보관한다. 유효한 대상 namespace의 uid_map/gid_map을 복원한 경우에만 내부 숫자로 변환한다. Linux 6.8의 in-memory map은 kernel global ID를 기준으로 하므로 부모 map을 중복 적용하지 않는다. 부모 관계는 namespace 계층·권한 범위를 설명하는 별도 근거다. 매핑 부재를 UID 0 또는 임의 overflow UID로 바꾸지 않는다. 변환은 해당 커널의 [from_kuid/from_kgid 의미](https://github.com/torvalds/linux/blob/v6.8/kernel/user_namespace.c)를 따른다.
- capability는 effective/permitted/inheritable/bounding/ambient 원본 비트와 이름, 소속 user namespace를 함께 출력한다. 미지원 비트는 원본을 보존한다. capability가 있다는 사실만으로 특정 호스트 자원 접근 허용을 계산하지 않는다.
- seccomp는 mode 0/1/2와 복원 상태를 제공한다. mode 2만으로 RuntimeDefault·사용자 지정 profile 이름을 정하지 않는다. no_new_privs는 해당 커널의 검증된 필드/비트 정의가 있을 때만 읽는다. ISF에서 검증하지 못한 값에 범용 offset을 적용하지 않는다.
- no_new_privs는 execve 관련 권한 획득 제약이며 모든 권한 변화나 FD 수신을 막는다고 설명하지 않는다. [Linux no_new_privs 문서](https://docs.kernel.org/userspace-api/no_new_privs.html)를 의미 기준으로 사용한다.

### 7. 마운트와 열린 자원 복원

1. namespace의 root mount에서 자식 mount 그래프를 제한 순회한다. mount 주소, vfsmount 주소, root dentry, parent, mountpoint, superblock, flags, 읽힌 propagation 관계를 보존한다. shared peer group·master/slave 관계를 읽은 경우 namespace 간 mount 전파 경로로 설명하되 실제 mount 작업 발생이나 K8s mountPropagation 설정을 역으로 확정하지 않는다.
2. 태스크의 `fs.root`/`fs.pwd`와 `(vfsmount,dentry)` 쌍을 기준으로 경로를 복원한다. mount root에서는 parent mount의 mountpoint로 넘어간다. 캐시 키에는 namespace·root·mount·dentry를 포함한다.
3. 컨테이너에 보이는 subtree와 호스트 기준의 subtree를 구조적으로 연결한다. 동일 superblock·inode, 같은 문자열, overlay의 backing filesystem만으로 `host_path_mapped`를 만들지 않는다. 호스트 쪽 alias가 여러 개면 후보를 모두 보존한다.
4. 파일시스템 origin과 민감한 호스트 자원 분류를 분리한다. 정상 컨테이너 rootfs·일반 볼륨도 노드 파일시스템에 존재할 수 있다. mount만으로 Kubernetes의 hostPath 선언 여부를 확정하지 않고 `host path mapping`으로 표시한다.
5. FD의 f_path, f_mode/f_flags를 복원한다. `O_RDONLY=0`을 누락으로 오해하지 않고 `O_PATH`를 읽기 가능 FD로 표시하지 않는다. mount read-only와 superblock read-only는 별도 근거로 보존하고 하위 mount도 개별 평가한다. `rw`는 쓰기 실행 성공을 뜻하지 않는다.
6. `nsfs` FD는 fs type과 검증된 객체 연결로 namespace 종류·대상을 복원할 수 있을 때만 연결한다. 이름 문자열만으로 namespace FD를 확정하거나 setns가 수행됐다고 표시하지 않는다. 장치 파일은 inode mode·rdev major/minor·mount flags를 표시하고 device 정책 허용 여부는 unknown으로 남긴다.
7. 삭제된 파일, 분리된 mount, chroot 밖의 열린 FD는 경로 대신 복원된 객체 관계를 유지한다. `not_reachable_from_current_root`와 경로 누락을 구분한다. `/proc`, `/sys`, `/dev`라는 경로명 자체는 호스트 전용 자원의 증거가 아니다.

### 8. 기존 제어 소켓과 연결

- `(scope, task identity, fd, file/sk address)`가 맞는 기존 holder/endpoint에만 관계를 만든다. Pod 이름, PID, 소켓 경로 문자열만 맞는 경우는 연결하지 않는다.
- 호출자 후보 Pod와 요청의 대상 container ID를 따로 유지한다. 다른 Pod를 대상으로 한 요청은 조사 항목이며 그 자체로 공격이나 권한 우회를 뜻하지 않는다.
- CRI에 남은 security context는 `recovered_cri_request`, 커널에서 읽은 상태는 `observed_kernel`로 표시한다. 이후 선택 입력으로 Pod spec을 받을 경우에도 `declared_spec`을 별도 출처로 둔다.
- `ExecSync`의 RPC status와 command exit, `Exec`의 streaming endpoint 준비를 기존 의미 그대로 유지한다. mount·FD·호출 근거가 함께 있어도 FD holder를 proven sender로 승격하지 않는다.

## Interfaces and File Layout

### 9. 모델과 함수 경계

새 핵심 모델은 `crates/rrudrok-core/src/isolation.rs`에 둔다. `CaptureScope`는 기존 control_socket 모듈의 타입을 재사용하며 범용 프레임워크 분리 작업을 추가하지 않는다.

| 타입 | 책임 |
|---|---|
| `Observed<T>` | `value: Option<T>`, state, reasons, evidence refs. 읽힌 0/false 보존 |
| `HostReference` | scope, namespace 기준, 호스트 경로 root 기준, provenance, 모순/누락 |
| `TaskIsolationRecord` | scoped ID, task/tid/tgid/starttime, Pod/container 연결 키, namespace, cred, 회수 상태 |
| `MountRecord` | mount/root/parent/mountpoint 식별자, 경로 후보, flag, 근거 |
| `HostAccessRecord` | 태스크·자원 ID, 관측 facts, FD/mode, control connection/call 참조, 제한 |
| `IsolationSnapshot` | scope, host reference, tasks, mounts, accesses, 항목별 진단과 순회 통계 |
| `KernelEvidenceRef` | 입력 ID, 객체/필드 경로, VA, 길이, 복원 가능한 물리 구간 참조, 읽기 상태 |

`KernelEvidenceRef`는 메모리 전부를 복제하지 않는다. 객체 필드의 원본 위치와 입력 식별자를 기록하고, 필요한 소규모 상세 레코드는 기존 JSONL/record_refs로 검증 가능하게 저장한다.

제안 함수:

```rust
// rrudrok-kernel/src/isolation/mod.rs
pub fn scan_isolation(
    kernel: &LinuxKernel,
    scope: &CaptureScope,
    processes: &[ProcessRecord],
    target_pids: &HashSet<i64>,
    options: &IsolationOptions,
) -> IsolationSnapshot;

// rrudrok-core/src/isolation.rs: 입력 자체를 읽지 않는 비교
pub fn compare_namespaces(
    host: &HostReference,
    task: &TaskIsolationRecord,
) -> Vec<NamespaceComparison>;

// rrudrok-storage/src/isolation.rs
pub(crate) fn persist_isolation(
    tx: &Transaction<'_>,
    snapshot: &IsolationSnapshot,
    details: &mut JsonlPackWriter,
) -> anyhow::Result<usize>;

impl AnalysisReader {
    pub fn isolation(&self, filter: &QueryFilter) -> anyhow::Result<IsolationView>;
    pub fn host_access(&self, filter: &QueryFilter) -> anyhow::Result<HostAccessView>;
}
```

`IsolationOptions`의 초기 기본 한도: node당 대상 태스크 65,536개, process당 thread 4,096개, namespace당 mount 8,192개, node당 고유 mount 65,536개, 경로 깊이 256, namespace 부모 깊이 32, UID/GID map extent 각각 512개, files table당 FD 4,096개, node당 고유 file 객체 65,536개, 새 객체 읽기 누적 64 MiB. 이는 분석기 예산이지 커널 최대치라는 주장이 아니다. 구조 크기·extent 표현은 profile로 검증하며 한도 초과 시 남은 범위와 `budget_exceeded`를 기록한다. CLI 옵션의 대량 추가는 하지 않고 NodeInputSpec의 기본 options로 전달한다.

### 10. 변경 파일

| 파일 | 작업 |
|---|---|
| `crates/rrudrok-core/src/isolation.rs`, `src/lib.rs` | 모델·scope ID·순수 비교, export |
| `crates/rrudrok-kernel/src/isolation/mod.rs` | preflight, 태스크 대상/예산, orchestration |
| `crates/rrudrok-kernel/src/isolation/namespaces.rs` | 호스트 기준, 태스크 namespace |
| `crates/rrudrok-kernel/src/isolation/credentials.rs` | cred/capability/maps/seccomp/no_new_privs |
| `crates/rrudrok-kernel/src/isolation/mounts.rs` | mount 그래프, root 기준 경로 복원 |
| `crates/rrudrok-kernel/src/isolation/host_access.rs` | FD 자원, nsfs, device, 구조 기반 참조 |
| `crates/rrudrok-kernel/src/lib.rs` | KernelAnalysisReport의 isolation, 기존 함수 wrapper 유지, options 전달 |
| `crates/rrudrok-storage/src/isolation.rs` | 저장·조회·Pod 집계·control 관계 생성 |
| `crates/rrudrok-storage/src/{lib,writer,reader,cluster}.rs` | 모듈/기능 등록, schema, Pod sections, cluster merge |
| `crates/rrudrok-storage/sql/schema_v6.sql` | 새 테이블과 version 6 |
| `crates/rrudrok-cli/src/{main,render}.rs` | 명령·section·텍스트/JSON 출력 |
| `docs/ISOLATION_HOST_ACCESS.md` | 구현 후 지원 범위·해석·실험 결과 |
| `tests/isolation-host-access/{README.md,fixture.py,verify.py}` | 로컬 K8s 시나리오와 독립 정답 비교 |

schema v6는 기존 v5 생성 흐름 뒤에 새 테이블을 더한다. `isolation_scopes`에 기준과 feature status, `isolation_tasks`에 task/Pod 필터 키, `isolation_mounts`에 mount 근거, `host_access_records`에 관계를 저장하고, 상세 JSONL은 record_refs로 연결한다. ID·scope·node·Pod UID·container ID를 필요한 조회 키로 둔다. M1 시점에는 mount/access 결과가 `not_analyzed`이며 빈 데이터가 접근 없음으로 해석되지 않게 한다. cluster merge는 새 테이블·record_refs·기능 상태를 모두 복사하되 기존 통신 `isolation_status`와 이름을 섞지 않는다.

## Implementation Tasks

### Task 1: 실제 입력 가능성 확인과 근거 모델

**Files:** 새 `crates/rrudrok-core/src/isolation.rs`, `crates/rrudrok-core/tests/isolation_tests.rs`, `crates/rrudrok-kernel/src/isolation/mod.rs`, `crates/rrudrok-kernel/tests/isolation_preflight_tests.rs`; 각 crate `src/lib.rs` export. 실험 기록은 `outputs/isolation-host-access-lab/preflight.json`.

- [x] 현재 HEAD와 대표 결과를 보존한다. 기존 `outputs/control-socket-lab/analysis-verified/` 및 동일 원본 입력으로 비교할 수 있게 baseline manifest와 binary hash를 기록한다.
- [x] `Observed<T>`, scoped ID, 비교 상태 테스트를 작성한다. `unknown_is_not_false`, `scope_prevents_address_collision`, `missing_starttime_is_not_zero_identity`가 기존 없는 구현에서 실패하는지 확인한다.
- [x] 모델·순수 비교와 preflight를 최소 구현한다. ISF field/symbol 유무와 실제 페이지 읽기 가능 여부를 분리하고 기존 ISF/메모리 읽기 API를 재사용한다.
- [x] `cargo test -p rrudrok-core --test isolation_tests` 및 `cargo test -p rrudrok-kernel --test isolation_preflight_tests`로 필드 누락·unsupported profile·일부 객체 누락을 검증한다.
- [x] 기존 덤프를 읽기 전용 조사해 host reference, nsproxy, cred, maps, fs.root, mount, f_path 항목의 observed/unavailable 수를 기록한다. 수집 정책 complete를 성공 조건으로 사용하지 않는다.

**완료 조건:** 어떤 부분을 현재 입력으로 구현할 수 있는지와 누락 원인을 구분할 수 있다. 페이지가 없는 항목은 뒤 작업에서 partial로 남기며 수집기 변경을 암묵적으로 포함하지 않는다.

### Task 2: 태스크별 격리 상태 복원

**Files:** 새 `crates/rrudrok-kernel/src/isolation/{namespaces,credentials}.rs`, `crates/rrudrok-kernel/tests/isolation_state_tests.rs`; 같은 crate의 `src/isolation/mod.rs` 및 `src/lib.rs`, `crates/rrudrok-storage/src/cluster.rs` 수정.

- [x] host/child user namespace, active PID와 pid-for-children 불일치, 서로 다른 thread cred, 호스트 기준 누락 fixture를 만든다.
- [x] `cargo test -p rrudrok-kernel --test isolation_state_tests`로 실패를 확인한 뒤 host reference와 task별 namespace/cred reader를 구현한다. 모든 필드 접근에 일치 ISF와 검증된 상수 profile을 적용한다.
- [x] UID map의 inline/외부 배열 표현, 중첩 userns의 global ID 변환, 읽기 실패, seccomp/nnp 미지원 형태를 검증한다. 미지원 구조를 같은 이름의 다른 layout으로 추측하지 않는다.
- [x] `userns_root_is_not_host_uid_zero`, `active_pid_namespace_is_not_children_namespace`, `thread_state_is_not_leader_state`, `missing_host_reference_stays_unknown`, `cred_pointer_conflict_is_retained`를 통과시킨다.
- [x] KernelAnalysisReport에 snapshot을 추가한다. 기존 public entry point는 기본 options wrapper로 유지하고 `NodeInputSpec`에서 options를 전달한다. target filter와 순회 제한을 결과 범위에 남긴다.

**완료 조건:** host-shared/distinct/unknown과 권한 상태가 태스크별 근거를 가지며, 실제 thread coverage를 넘는 Pod 전체 결론이 생성되지 않는다.

### Task 3: M1 저장과 격리 상태 CLI

**Files:** 새 `crates/rrudrok-storage/src/isolation.rs`, `crates/rrudrok-storage/sql/schema_v6.sql`, `crates/rrudrok-storage/tests/isolation_storage_tests.rs`; 같은 crate의 `src/{lib,writer,reader,cluster}.rs`, `crates/rrudrok-cli/src/{main,render}.rs`, `crates/rrudrok-cli/tests/cli_tests.rs`.

- [x] v5 결과에서 새 기능 unavailable, v6 round trip, node/capture/Pod UID 충돌, 이름이 중복된 selector 테스트를 작성하고 `cargo test -p rrudrok-storage --test isolation_storage_tests`로 실패를 확인한다.
- [x] schema와 `persist_isolation`, `AnalysisReader::isolation`을 구현한다. inventory 보완 이후 Pod 이름을 연결하고, UID가 다른 동명 Pod를 합치지 않는다. API 실패·빈 결과·분석 범위 제외를 구분한다.
- [x] `show share-host --pod namespace/pod --detail`, `show pod ... --section share-host`, `inspect isolation:task:<hash>`와 JSON 출력을 연결한다. Pod section 14로 추가하며 section 01 boundary와 기존 cross-node isolation_status를 유지한다.
- [x] `cargo test -p rrudrok-storage --test isolation_storage_tests`와 `cargo test -p rrudrok-cli`를 통과시킨다. 부분 태스크 집계, 상태 요약, 제어문자 escape, detail/JSON 일치와 오래된 DB read-only 여부를 검사한다.
- [x] 실제 덤프의 M1 결과에서 namespace 기준·관측 태스크 수·unknown 원인을 확인하고 문서에 지원 profile을 기록한다. M2 미구현은 not_analyzed로 보인다.

**완료 조건:** M2를 기다리지 않아도 조사자가 격리 상태와 권한 범위를 조회하고 원본 필드까지 추적할 수 있다.

### Task 4: 마운트 경로와 FD 자원 관계

**Files:** 새 `crates/rrudrok-kernel/src/isolation/{mounts,host_access}.rs`, `crates/rrudrok-kernel/tests/isolation_mount_tests.rs`, `crates/rrudrok-kernel/tests/host_access_tests.rs`; 같은 crate의 `src/isolation/mod.rs` 연결. 기존 `src/processes.rs` 경로 함수는 결과 의미를 변경하지 않는다.

- [x] bind mount/chroot/root 밖 FD/분리 mount, 동일 경로 decoy, overlay·일반 볼륨 fixture를 만든다. `cargo test -p rrudrok-kernel --test isolation_mount_tests`로 미구현 실패를 확인한다.
- [x] root와 mount 경계를 따르는 경로 reader와 host mapping을 구현한다. ancestor/parent 관계의 누락, 순환, 충돌은 부분 결과로 보존한다. host alias가 여러 개면 하나로 단정하지 않는다.
- [x] `ro_parent_does_not_override_rw_submount`, `same_superblock_is_not_host_exposure`, `path_cache_is_mount_scoped`, `unreachable_fd_keeps_object_identity`, `shared_mount_relation_is_not_completed_mount`를 통과시킨다.
- [x] FD flags/mode, nsfs 및 device metadata reader를 구현한다. 공유 files table은 한 번 읽되 각 holder는 보존한다. `O_PATH`, 읽기 전용 0, 상속 FD, namespace handle만 있는 fixture를 검증한다.
- [x] `cargo test -p rrudrok-kernel --test host_access_tests`를 통과시킨다. 검사 대상은 `held_fd_is_not_proven_open_or_write`, `nsfd_is_not_setns`, `device_node_is_not_device_permission`, `truncated_walk_is_partial`을 포함한다.

**완료 조건:** 컨테이너 경로 → mount/object → 호스트 기준 경로가 구조 근거로 연결되며, 연결되지 않는 경우도 누락 위치를 설명한다.

### Task 5: M2 호스트 접근 조회

**Files:** `crates/rrudrok-storage/src/isolation.rs`, `crates/rrudrok-storage/tests/isolation_storage_tests.rs`, `crates/rrudrok-cli/src/{main,render}.rs`, `crates/rrudrok-cli/tests/cli_tests.rs`.

- [x] mounted-only, FD-held, fd-only detached resource의 저장·조회 fixture를 추가하고 실패를 확인한다. mount 접근 경로와 FD holder 목록이 독립적으로 남아야 한다.
- [x] `AnalysisReader::host_access`, Pod section 15, `show host-access`, `inspect host-access:<hash>`를 구현한다. 위험 점수 대신 resource kind, mapping, holder, observed facts, recovery를 표시한다.
- [x] `--pod`, `--pid`, `--node`, limit 필터가 상세 근거를 다른 범위로 넓히지 않도록 검증한다. 결과가 0개일 때 queried/scanned/skipped와 partial 여부를 표시한다.
- [x] `cargo test -p rrudrok-storage --test isolation_storage_tests`와 `cargo test -p rrudrok-cli`를 통과시킨다. 좁은 터미널·긴 path·non-UTF8·JSON에서 정보와 제어문자 처리를 확인한다.

**완료 조건:** 경로 노출과 FD 참조를 구분해 조회할 수 있으며 사용자에게 `read/write succeeded` 같은 근거 없는 상태가 보이지 않는다.

### Task 6: M3 기존 제어 소켓 근거 연계

**Files:** `crates/rrudrok-storage/src/isolation.rs`, `crates/rrudrok-storage/src/writer.rs`, `crates/rrudrok-storage/tests/isolation_storage_tests.rs`; `crates/rrudrok-cli/src/render.rs`.

- [x] 정확한 socket 연결, 같은 path의 decoy, 상속 holder 2개, 다른 capture의 동일 주소, 응답만 잔존한 호출 fixture를 추가한다.
- [x] 기존 control trace 저장과 Pod inventory 보완 뒤 scoped object/holder 일치를 검사하여 HostAccessRecord에 기존 connection/call ID를 연결한다. 불일치는 후보를 확정 연결로 저장하지 않는다.
- [x] CRI request security context와 kernel observed state를 별도 출처로 표시한다. 서로 다른 시점의 값이 다르다는 이유로 설정 위반이나 변경 행위를 확정하지 않는다.
- [x] `cargo test -p rrudrok-storage --test isolation_storage_tests`를 통과시킨다. `rpc_ok_exit_7_remains_command_failure`, `exec_url_is_not_execution_result`, `shared_holder_is_not_sender`, `request_config_is_not_current_state`를 포함한다.

**완료 조건:** 조사자가 자원 노출에서 기존 연결·호출 inspect로 이동할 수 있고 기존 제어 소켓의 한계를 유지한다.

### Task 7: 로컬 K8s 실제 수집, 회귀 비교, 문서

**Files:** 새 `tests/isolation-host-access/{README.md,fixture.py,verify.py}`, `docs/ISOLATION_HOST_ACCESS.md`; 실행 산출물은 `outputs/isolation-host-access-lab/`.

- [x] 기존 VM 원본 디스크를 보존하는 overlay 기반 로컬 K3s 환경을 사용한다. kernel/runtime/K8s/collector commit/ISF fingerprint와 시나리오 manifest를 기록한다.
- [x] 아래 Validation matrix를 순차 배포한다. 사용자 프로세스 상태를 유지하는 barrier를 둔 뒤 `/proc` namespace/status/maps/mountinfo/FD 관측을 독립 oracle로 저장한다. oracle은 분석기 입력으로 제공하지 않는다.
- [x] 지정된 `/Users/choseong-yur/Desktop/dir/BoB/Project/7.tools/selectiveCollection/PodDump`와 `.../KernelDump`의 검증된 빌드로 User Process/Kernel 메모리를 수집한다. 수집 CLI는 그 checkout의 `--help`와 기존 capture.py를 확인해 확정하고 임의 옵션을 가정하지 않는다.
- [x] 해시와 manifest를 검증한 새 capture를 변경 전 binary와 새 binary에 각각 분석시킨다. 새 분석은 `rrudrok analyze --kernel-dump <capture/kernel> --isf <matching-isf> --pod-manifest <manifest> --pod-core-dir <core-dir> --verify-hashes --out <new-output>` 흐름을 사용한다.
- [x] 검증기를 `python3 tests/isolation-host-access/verify.py outputs/isolation-host-access-lab target/debug/rrudrok` 계약으로 구현한다. 입력 경로·정답·실제 관측·미관측 이유·baseline 차이·시간/메모리/결과 크기를 verification.json에 기록한다.
- [x] `cargo fmt --all -- --check`, `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo +1.85.0 check --workspace --locked`를 실행한다. 새 변경과 관련된 실패를 해결하고, 동일 대표 덤프의 기존 process/FD/network/control 의미 결과를 비교한다.
- [x] Ponytail 검수 후 필요한 수정만 하고 관련 검증을 다시 수행한다. 문서는 관측한 kernel/runtime 조합과 synthetic-only 검증을 분리한다. VM·Pod 정리 및 사용자 산출물 보존 상태를 기록한다.

**완료 조건:** 기본 사례의 긍정·부정 대조가 실제 수집물로 확인되고, 미지원/미수집 항목은 수치와 이유로 드러난다. 특정 userns 등 live 환경 미지원 항목은 synthetic-only라고 표시하며 실제 검증 완료로 세지 않는다.

## Validation

### 11. 필수 실험 행렬

| 사례 | 실제 확인할 결과 | 오판 방지 |
|---|---|---|
| 제한된 일반 Pod | 기본 ns 분리, 읽힌 caps/seccomp/nnp | 전체 안전 판정 없음 |
| hostPID / hostNetwork / hostIPC 각각의 Pod | 해당 ns의 host_shared | 의도된 공유를 탈출로 판정하지 않음 |
| shared-process namespace의 복수 컨테이너 | Pod 내부 공유와 호스트 기준 공유를 분리 | 같은 Pod라서 모든 경계가 같다고 집계하지 않음 |
| 일반 root와 지원되는 userns root | kernel UID와 namespace 내부 UID/caps 범위 | 내부 root를 host root로 오인하지 않음 |
| caps drop/add, seccomp mode, allowPrivilegeEscalation 변화 | 실제 커널 상태와 요청 설정 별도 비교 | mode에서 profile 이름 추정 금지 |
| 전용 VM 디렉터리의 RO/RW bind mount | 컨테이너 경로와 호스트 경로 mapping | 같은 문자열의 컨테이너 로컬 decoy 제외 |
| mounted-only / open-read / open-write / O_PATH | mount와 FD mode별 관측 facts | open-write FD만으로 파일 변경 주장 금지 |
| read-only 부모 + writable 하위 mount | 자원별 mount flag | 부모 flag의 일괄 상속 금지 |
| 지원되는 shared/slave mount 또는 합성 그래프 | 전파 관계와 호스트 기준 객체 연결 | 전파 가능 경로를 작업 이력으로 표시하지 않음 |
| 상속 FD / namespace FD만 보유 | 모든 holder, namespace 참조 | sender/open 주체/setns 완료 추정 금지 |
| 정상 overlay rootfs·일반 볼륨·장치 메타데이터 | origin과 민감 자원 분리, device policy unknown | 공유 backing fs를 임의 호스트 파일 접근으로 표시하지 않음 |
| 기존 runtime socket 시나리오 | 실제 connection/call ID 연계 | RPC status와 command exit, retained/replayed 바이트 의미 유지 |
| 같은 이름의 Pod 재생성·다중 scope | UID·capture별 독립 결과 | PID·주소·이름만으로 관계 합치지 않음 |
| 페이지 누락·ISF 누락·순환·상충·예산 | 항목별 partial/unknown | 빈 값 또는 0을 안전 상태로 변환하지 않음 |

thread별 상태 차이, 드문 namespace/map layout, 악성 순환 객체, 다중 scope 충돌은 합성 fixture로 반드시 검증한다. 실제 환경에서 지원하지 않는 조합은 임의로 성공 처리하지 않는다. 실험 디렉터리는 VM의 전용 `/var/lib/rrudrok-lab/`를 사용하고 실제 사용자 호스트의 민감 파일에 쓰는 시나리오는 포함하지 않는다.

기존 collector로 필요한 객체가 빠지는 경우 `preflight.json`과 실패 필드의 페이지 범위를 먼저 확보한다. 이후 필요한 태스크의 cred/nsproxy/fs/mount 참조 페이지를 추가 수집하는 변경은 **별도 수집기 작업**으로 제안하고 추가로 수집한 바이트·시간·개인정보 범위를 검증한다. 분석기에서 없는 값을 추정해 실험을 통과시키지 않는다.

## Proposed CLI

### 12. 명령과 출력 의미

사용자 지시에 따라 namespace 비교 조회는 `share-host`로 명명한다. 호스트와 공유하는 namespace와 분리된 namespace를 함께 보여주고, `--detail`에서 UID·capability·seccomp 등 권한 해석을 보강한다. 호스트 파일·마운트·FD·제어 소켓 관계는 `host-access`로 조회한다. Pod section 이름도 `share-host`로 맞추고 내부 모델과 evidence ID의 `isolation` 이름은 유지한다.

```sh
rrudrok show share-host --pod namespace/pod --detail
rrudrok show host-access --pod namespace/pod --detail
rrudrok show pod namespace/pod --section share-host,host-access
rrudrok inspect isolation:task:<hash>
rrudrok inspect host-access:<hash>
```

기존 `show control-sockets`, `show pod --section control`, `inspect control:connection:...`는 유지한다.

아래는 실제 측정값이 아닌 **출력 설계 예시**다. 기존 RRUDROK 헤더·상태 색·표·Evidence 형식을 사용한다.

```text
RRUDROK  Host sharing
PARTIAL
POD           PID   NAMESPACE  HOST RELATION  RECOVERY
lab/worker    3201  pid        distinct       observed
                   mount      distinct       observed
                   network    host_shared    observed
                   user       distinct       observed
                   ipc        unknown        missing_page

Credentials  kernel euid=100000  namespace euid=0
Capabilities CAP_SYS_ADMIN  userns=child
Restrictions seccomp=filter  no_new_privs=true
Scope        1 process / 2 threads observed; thread walk complete
Evidence     isolation:task:<hash>
```

```text
RRUDROK  Host access
AVAILABLE
POD         RESOURCE        HOST MAPPING                          OBSERVED
lab/worker  /host-lab/data   /var/lib/rrudrok-lab/data              mount, fd_held
lab/client  /run/ctl.sock    /run/k3s/containerd/containerd.sock    control_peer

Resource    /host-lab/data  mount=rw  superblock=rw
Holder      pid=3201 fd=7  mode=write
Facts       host_path_mapped, fd_held
Limits      opener_unknown, completed_io_not_observed
Evidence    host-access:<hash>
```

`AVAILABLE`은 이 기능의 분석 결과를 제공한다는 의미이며 안전·침해·행위 이력 완전성 판정이 아니다. 각 행의 recovery와 feature diagnostics를 별도로 표시한다. `inspect`는 객체 주소, field chain, host 기준, scope, Pod 귀속 근거, 원본 위치 및 누락 이유를 설명한다.

## Completion Criteria

- M1: 관측 태스크의 격리 상태와 권한 범위를 근거까지 조회하며 host 기준 누락·스레드 차이·userns root 오판이 없다.
- M2: mount 경계를 넘는 호스트 경로 대응과 FD 참조를 복원하고, 노출·보유·사용을 섞지 않는다.
- M3: 기존 제어 소켓 연결/호출로 이동할 수 있고 sender·RPC·응답의 기존 제한을 유지한다.
- 지정 수집기로 수행한 실제 K8s 실험과 합성 테스트를 분리하여 기록한다. 기존 대표 출력의 의미와 구버전 DB 조회가 유지된다.
- snapshot 하나로 탈출 시점·전체 접근 이력·완전한 접근 권한을 증명하지 않는다. 각 결과의 근거와 판단할 수 없는 범위가 CLI와 JSON 모두에 남는다.
