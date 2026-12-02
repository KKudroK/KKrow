# 호스트 공유 상태와 접근 경로 분석

`rrudrok show share-host`는 수집된 커널 메모리에서 호스트 공유 상태와 접근 경로를 함께 조회한다. `--kind sharing`은 태스크의 namespace와 호스트 기준 객체 및 자격 정보를 비교하고, `--kind access`는 host path mapping, 열린 FD, namespace/device handle과 기존 runtime control 연결을 조회한다. 이 분석 자료는 schema 6부터 저장하며 기존 결과는 읽기 전용으로 조회한다.

```sh
rrudrok show share-host --pod namespace/pod --detail
rrudrok show share-host --pod namespace/pod --kind sharing --detail
rrudrok show share-host --pod namespace/pod --kind access --detail
rrudrok show share-host --pod namespace/pod --detail --json
rrudrok show pod namespace/pod --section share-host
```

`--kind`를 생략하면 Host sharing과 Host access 출력 영역을 함께 보여준다. Pod 보고서의 `[09] share-host` 섹션(`--section share-host` 또는 `host-access` 별칭)에도 두 결과를 통합해 표시한다.

`--pod`, `--node`, `--pid`, `--target-id`는 두 결과에 동일하게 적용한다. `--target-id`는 저장된 PodDump 대상 ID를 의미하며 같은 노드·수집·부팅 범위에서 연결된 process key를 따라 태스크를 선택한다. container ID나 근거 ID를 대신 받지 않는다. 여러 노드의 ID가 중복되면 `--node` 또는 노드 접두사 ID로 구분한다. `--limit`과 `--offset`은 공유 태스크 목록과 접근 관찰 목록에 각각 적용하며 `--all`은 각 목록의 개수 제한을 해제한다. `--all`은 분석 종류 선택과 별개이므로 `--kind access --all`은 접근 관찰 전체를 뜻한다.

`--json`은 필드별 값, 복원 상태, 원본 메모리 주소·길이·입력 식별자와 제한을 제공한다. 종류를 지정하면 해당 기존 JSON 구조를 그대로 반환하며 생략하면 `{"sharing": {...}, "access": {...}}`로 반환한다. 각 영역의 복원 상태를 따로 유지하므로 구버전 자료의 unavailable이나 일부 자료의 partial이 숨겨지지 않는다. 기존 `--section boundary`는 수집 범위·시점 설명이다.

## 핵심 로직

1. 일치하는 ISF와 init symbol을 사용하고 호스트 PID 1의 전역 PID, active PID namespace level과 초기 PID namespace 객체를 검증한다. namespace 기준과 현재 호스트 root 문맥의 차이를 보존한다.
2. PodDump의 대상 PID와 KernelDump의 프로세스 목록을 연결한 뒤 태스크·스레드별 nsproxy, thread_pid, cred, fs, files를 읽는다. active PID namespace와 pid-for-children을 구분한다.
3. namespace 객체 주소와 inode 번호를 동일 capture/node/boot 범위 안에서 비교한다. 결과는 host_shared/distinct/unknown이며 여러 태스크의 차이는 mixed로 집계한다.
4. kernel UID/GID와 namespace 내부 UID/GID를 분리한다. in-memory UID map의 kernel global ID 의미를 따르며 부모 map을 중복 적용하지 않는다. capability 원본 비트·이름·user namespace 범위, seccomp mode, no_new_privs를 함께 보존한다.
5. mount namespace root와 자식 mount를 순회하고 `(vfsmount,dentry)` 및 태스크 root를 기준으로 부모 관계를 따라간다. bind mount와 chroot, 하위 mount, 가림 관계를 고려해 호스트 경로를 연결한다. 문자열이나 같은 superblock만으로 연결하지 않는다.
6. FD에서 file/f_path/inode/socket을 복원한다. 읽기 전용 FD 값 0과 O_PATH를 구분하고, 공유·상속된 FD의 모든 관측 holder를 유지한다. nsfs와 socket attachment는 객체 연결을 검증한다.
7. 정확한 scope·태스크·FD·socket 일치가 있는 기존 control connection/call ID를 연결한다. 호출자 후보와 대상 container는 별개다.

## 상태와 한계

- AVAILABLE/PARTIAL/UNAVAILABLE은 복원 상태다. 격리의 안전성이나 침해 여부를 나타내지 않는다.
- 호스트 경로 연결은 완료된 I/O의 증거가 아니며 FD holder는 직접 open한 주체 또는 RPC sender로 확정되지 않는다.
- `vfsmount.mnt_flags`의 MNT_READONLY는 Linux 6.8에서 0x40이다. superblock의 읽기 전용 비트와 구분한다. 부모 RO 상태를 하위 mount에 일괄 적용하지 않는다.
- seccomp mode 2만으로 profile 이름이나 허용 syscall 전체를 알 수 없다. no_new_privs는 execve 관련 제약이며 모든 권한 변화나 FD 수신을 막는다는 뜻이 아니다.
- LSM, ACL, idmapped mount와 device 정책 전체를 계산하지 않으므로 완전한 접근 허용 여부를 판정하지 않는다.
- selective capture의 정책 완료는 모든 참조 객체가 수집됐거나 원자적 snapshot임을 의미하지 않는다. 미수집·미지원·순회 제한은 원인과 함께 보존한다.
- 라이브 API·audit/eBPF 입력이나 과거 전체 행위 이력을 필수로 하지 않는다. 한 snapshot으로 namespace 전환 시점·탈출·공격 성공을 확정하지 않는다.

## 검증 범위

로컬 QEMU x86-64 VM, Ubuntu 24.04.5, Linux 6.8.0-142-generic, K3s v1.36.5+k3s1에서 8개 Pod를 구성했다. 일반 root, 제한된 권한, hostPID/hostNetwork/hostIPC, shareProcessNamespace, user namespace 및 마운트/FD 대조군을 지정한 PodDump·KernelDump로 수집했다. 독립 `/proc` oracle은 분석기 입력에 포함하지 않는다.

실제 user namespace 프로세스에서 kernel euid 2689400832와 namespace euid 0을 복원했다. RO 부모의 RW 하위 mount, 읽기/쓰기/O_PATH FD, 상속 holder, namespace handle과 기존 제어 소켓의 실제 CRI wire replay를 검증한다. 큐 replay는 제어된 잔존 바이트 실험이며 자연 회수율을 뜻하지 않는다.

세부 결과와 최종 수치는 `outputs/isolation-host-access-lab/verification.json`, `logs/`, `review.md`, `capture-timing.json`에 기록한다. 합성 byte fixture는 chroot, overmount, namespace 차이, UID map layout, 누락 페이지·예산·구버전 DB·다중 scope 충돌을 검증한다. 실험한 kernel profile 외의 지원을 자동 선언하지 않는다. no_new_privs 상수 fallback은 검증한 6.8.0-142-generic 64-bit profile에만 적용하며 다른 profile은 명시적 ISF 상수 또는 unsupported를 사용한다.


최종 검증: 전체 테스트 133개, Clippy `-D warnings`, Rust 1.85 check, formatting 통과. 주 실험 8개 Pod/18개 태스크에서 namespace 108건과 자격·제약 값 72건 및 FD 대응을 확인했다. 별도 캡처의 보강 실험 2개 Pod/4개 태스크에서 `CAP_NET_BIND_SERVICE`만 부여한 상태와 동일 경로의 컨테이너 내부 decoy가 호스트 경로로 판정되지 않는 것을 확인했다. 서로 다른 수집의 태스크 ID와 capture ID가 겹치지 않는 것도 검사했다. 최종 주 실험 결과는 `outputs/isolation-host-access-lab/analysis-final/`, 보강 결과는 `outputs/isolation-host-access-lab/supplemental/analysis/`다.

[설명 슬라이드](https://www.figma.com/slides/08LcX8BsZybZ483YiBx6cr)는 13~20장이다. 로직 설명의 도형·텍스트는 개별 편집할 수 있고, 실행 화면은 검증된 실제 출력의 발췌를 이미지로 재구성했다.

명령 통합 검증에서는 기존 두 K3s 분석 결과(주 실험 태스크 18개·접근 관찰 213개, 보강 실험 태스크 4개·접근 관찰 29개)를 재사용했다. 16개 필터·페이지 조건과 Pod 보고서·inspect 6개 조건에서 JSON 및 터미널 출력 108개를 비교해 기존 단일 결과와의 일치를 확인했다. 기존 기능 브랜치에서 통합 후 전체 테스트 176개, Clippy, Rust 1.85, 포맷 검사를 통과했다. 비교 기록은 `outputs/host-sharing-cli/verification.json`이다.
