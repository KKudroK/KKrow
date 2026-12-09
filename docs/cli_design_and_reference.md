# KKrow CLI 설계 기준과 명령어 명세 (Schema v13)

`kkrow`는 Kubernetes 노드 커널 메모리(`KernelDump`: LiME·ISF)와 파드 프로세스 메모리(`PodDump`: ELF Core·manifest)를 `analyze` 단계에서 한 번 분석해 단일 SQLite 파일(`analysis.db`)에 모두 저장한다. 모든 분석·복호화·코드 복원·행위 판정은 `analyze`에서 끝나며, `show` 명령은 저장된 DB를 읽기 전용으로 조회하고 정렬해 출력할 뿐 추가 분석을 수행하지 않는다.

이 문서는 분석기 CLI를 설명한다. 자연어 조회에 사용하는 고정 화면 설명과 모델 지침은 [kk-agent 문서](../mcp/kk-agent/README.md)를 참고한다.

---

## 1. CLI 설계 원칙

1. **사각지대 없는 51/51 테이블 직접 조회**: 행위(`activities`)나 교차 연결로 묶이지 않은 단독 데이터라도 Schema v13의 물리 테이블 51개 전부를 `show` 하위 명령으로 직접 조회할 수 있다. 복원된 함수 목록·역어셈블·의사코드·호출 그래프(`code_units`, `code_edges`)도 별도 연결 없이 바로 열람할 수 있다.
2. **MCP·자동화 친화 인터페이스**:
   - `kkrow show capabilities --json`을 호출하면 설치한 바이너리의 전체 `show` 명령어, 허용되는 전역·전용 필터, JSON 출력 구조, 51개 테이블 대응표가 나온다.
   - 모든 목록 조회의 `--json` 출력은 동일한 페이지네이션 봉투(`items`, `total`, `limit`, `offset`, `has_more`, `filters`)를 사용한다.
   - 해당 명령에 적용할 수 없는 전역 필터(예: 노드 전역 테이블에 `--pid` 지정)를 넘기면 조용히 무시하지 않고 `unsupported_filter` 구조화 오류와 허용 필터 목록을 돌려준다.
   - `show find <QUERY>`로 DB 전체에서 키워드·IP·경로·심볼·주소를 찾고, `show entity <KIND> <ID>`로 한 대상에 연결된 행위·원문 바이트·복원 코드를 한 번에 따라간다.
3. **원문 출력과 안전한 터미널 표시**: 환경변수·명령행 인자·복구된 자격 증명·세션 원문은 자동으로 가리지 않고 원문 값을 출력하되, 터미널 제어 문자가 화면을 조작하지 못하게 안전하게 표시한다.
4. **MITRE ATT&CK 매핑 제거**: 분석·저장·조회에 ATT&CK 기법 매핑과 `show attack` 명령을 두지 않는다.

---

## 2. 최상위 명령어

| 명령어 | 역할 | 주요 옵션 |
|---|---|---|
| `kkrow init [PATH]` | 노드별 입력 경로를 적는 `case.json` 템플릿 생성 (기본 `case.json`, 기존 파일 보존) | - |
| `kkrow use <OUT_DIR>` | 현재 작업 폴더에 기본 결과 디렉터리(`.kkrow.json`) 저장 | - |
| `kkrow analyze` | 단일·다중 노드 덤프를 분석해 독립 실행 가능한 Schema v13 `analysis.db` 생성 (내부 자동 LZ4 압축, 별도 압축 옵션 없음) | `--case <FILE>`, `-o/--out <DIR>`, `--check-inputs`, `--verify-hashes`, `--skip-aead-core-scan`, `--timeout <SEC>`, `--kernel-dump`, `--isf`, `--pod-manifest`, `--pod-core-dir`, `--container-core-manifest`, `--daemon-core`, `--control-socket-path` |
| `kkrow ioc --key` | 숨김 입력으로 현재 OS 사용자의 VirusTotal API 키 등록 또는 교체 | - |
| `kkrow ioc search` | 선택한 분석 DB에서 공인 IP와 공개 도메인을 찾아 VirusTotal 평판 저장 | `-o/--out <DIR\|DB_PATH>` |
| `kkrow show [SUBCOMMAND]` | 저장된 Schema v13 증거·복원 코드·행위 프로비넌스를 읽기 전용으로 조회 (하위 명령 생략 시 `summary`) | 아래 공통 옵션 및 43개 하위 명령 참고 |

공통 출력 옵션은 `--json`, `--quiet`, `--width <40..500>`이다. `kkrow mcp`는 대화형 조회를 연다.

- `--skip-aead-core-scan`: Pod Core 전체의 정렬 간격 AEAD 암호문 탐색만 생략한다. 페이지 캐시·포인터 기반 암호문 검사, 세션, 자격 증명, 행위 분석은 그대로 수행한다.

### 네트워크 IoC 평판

- `kkrow ioc --key`는 사용자 터미널에서만 키를 숨김 입력받는다. 등록 키는 macOS Keychain, Windows Credential Manager 또는 Linux Secret Service에 저장한다. Linux 대화형 검색에서 저장소에 접근할 수 없으면 해당 검색에만 사용할 키를 숨김 입력받을 수 있다.
- `kkrow ioc search`는 명시한 `-o`, `KKROW_OUT` 또는 이전 이름 `RRUDROK_OUT`, `kkrow use`로 선택한 결과, 현재 폴더의 `analysis.db` 순으로 대상 DB를 결정한다. 조회 대상은 기존 관측의 정규화된 공인 IP와 공개 도메인이다. URL에서는 공개 호스트만 추출한다.
- 성공 응답의 판정 집계, 분석 시각, 조회 시각은 같은 DB의 `ioc_reputation`에 즉시 기록한다. 지표 종류와 정규화 값이 같은 성공 결과가 이미 있으면 재검색에서 건너뛴다. HTTP 404는 저장 없이 넘어가므로 다음 검색의 후보가 될 수 있다. 인증 오류나 요청 한도에 도달하면 검색을 중단하고 남은 건수를 표시한다.
- `kkrow show indicators --kind domain` 또는 `--kind ip`는 URL에서 찾은 호스트까지 포함하고 각 관측의 원본 값과 출처를 보존한다. JSON은 정규화한 대상에 `lookup_target`, 저장된 결과에 `reputation`을 사용한다. 평판이 없으면 `reputation` 필드를 생략하고, 악성 판정 0건은 숫자 `0`으로 표시한다. 조회는 API 키와 네트워크 없이 동작한다.

---

## 3. `show` 공통 옵션

- **결과 지정**: `-o/--out <DIR|DB_PATH>`. `kkrow use`로 기본 폴더를 고를 수 있고, `show capabilities`에는 결과 폴더가 필요 없다.
- **페이지네이션**: `--limit <N>` (텍스트 기본 20, JSON 기본 50), `--offset <N>` (기본 0), `--all` (건수 제한 해제)
- **범위 필터**: `--node <NODE>`, `--pod <POD>`, `--pid <PID>`, `--target-id <ID>` (명령별 허용 범위는 `show capabilities --json`에서 확인)
- **상세 출력**: `--detail` (저장된 상세 JSON·근거·복원 본문 포함)

---

## 4. `show` 하위 명령어 전체 목록 (43개, 51/51 테이블 커버)

### 4.1 탐색·MCP 자기 설명 (`Discovery`, 3개)

| 명령어 | 조회 대상 및 역할 | 전용 옵션 |
|---|---|---|
| `show capabilities` | 모든 `show` 명령, 허용 필터, 51개 DB 테이블 매핑을 스스로 설명 | - |
| `show find <QUERY>` | 키워드·IP·경로·함수명·ID·16진수 주소로 DB 전체를 교차 검색해 엔티티와 후속 조회 명령 반환 | - |
| `show entity <KIND> <ID>` | 지정한 엔티티(`process`, `pod`, `file`, `socket`, `pipe`, `buffer`, `session`, `secret`, `drift`, `code_unit`, `goroutine`, `object`, `activity`, `structure`, `indicator`, `anomaly`, `carved`, `host_access`, `peer_relation`)의 상세 정보와 연결 행위·바이트·코드 조회 | - |

### 4.2 실행·수집 메타데이터 (`Metadata`, 5개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show [summary]` | `analysis_runs`, `capture_nodes`, 전체 테이블 건수, 커버리지·진단 요약 | - |
| `show nodes` | `capture_nodes` (노드 메타데이터, KASLR 슬라이드, `root_pgt_phys_be`, 수집 정책·시각) | - |
| `show inputs` | `inputs` (LiME, ELF Core, 매니페스트, ISF 입력 목록과 해시·수집 상태) | `--kind`, `--status` |
| `show coverage` | `coverage` (하위 시스템별 추출 건수, 상한 도달 여부, 누락 건수) | `--subsystem`, `--capped-only` |
| `show diagnostics` | `diagnostics` (단계별 경고·오류·진단 코드) | `--severity`, `--stage`, `--code` |

### 4.3 Kubernetes·격리·자격 증명·드리프트 (`Kubernetes`, 7개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show pods` | `pods` (활성·종료 파드 목록 또는 파드에서 관측된 Kubernetes 네임스페이스별 집계) | `--namespace`, `--state`, `--group-by-namespace` |
| `show pod <SELECTOR>` | 단일 파드의 프로세스·소켓·세션·시크릿·드리프트·피어·행위 통합 요약 | - |
| `show host-accesses` | `host_accesses` (호스트 네임스페이스 공유, 호스트 마운트, 제어 소켓 접근) | `--kind`, `--severity` |
| `show secrets` | `secrets`, `secret_sightings` (복구된 원문 시크릿·JWT·소유자 불일치·발견 위치) | `--kind`, `--mismatch-only`, `--cross-pod`, `--cross-node`, `--sightings` |
| `show between` | `peer_relations` (노드 내부·노드 간 4단계 피어 통신 관계, VIP NAT, TCP 검증) | `--peer`, `--tier`, `--kind`, `--cross-node-only` |
| `show drift` | `drift_files` (컨테이너 파일시스템 드리프트, `memfd`/삭제 실행 파일, 복호화 파일) | `--kind`, `--unlinked-only`, `--decrypted-only`, `--path` |
| `show diff` | `replica_differences` (같은 워크로드 레플리카 간 기준 대비 차이) | `--stem`, `--category`, `--severity` |

`show diff`는 수집된 Pod 메타데이터에서 같은 네임스페이스와 같은 직접 컨트롤러 UID가 확인된 활성 Pod만 비교합니다. 기존 결과 DB에 이 비교 기준을 적용하려면 원본 수집본에 `kkrow analyze`를 다시 실행해야 합니다.

### 4.4 프로세스·스레드·메모리 맵·네임스페이스 (`Process`, 5개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show processes` | `processes`, `process_candidates` (활성·종료 SLAB·Core 전용·센서스 프로세스 및 귀속 후보) | `--lifecycle`, `--ppid`, `--comm`, `--runtime`, `--unlinked-only`, `--cred-differs`, `--candidates` |
| `show threads` | `threads` (커널 스레드, 실행 중 시스템 콜 번호·이름·인자, 레지스터, 스택 프레임) | `--process`, `--syscall`, `--on-cpu-only` |
| `show vmas` | `vmas` (프로세스 가상 메모리 영역, 권한, 익명·실행·삭제 매핑) | `--process`, `--exec-only`, `--writable-only`, `--anon-only`, `--unlinked-only`, `--path` |
| `show anomalies` | `code_anomalies` (실행 코드 페이지 변조, 익명 실행 영역, 후킹 바이트) | `--process`, `--kind` |
| `show namespaces` | `namespaces` (Linux 7종 네임스페이스 `net`/`mnt`/`pid`/`ipc`/`uts`/`user`/`cgroup`, 호스트 init 여부) | `--kind`, `--host-only`, `--inum` |

### 4.5 파일·파이프·소켓·네트워크·버퍼·로그·카빙 (`I/O & Net`, 9개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show open-files` | `open_files` (프로세스별 열린 FD, `f_pos`, `f_flags`, `f_mode`, 파일/소켓/파이프 주소) | `--process`, `--kind`, `--path`, `--unlinked-only` |
| `show files` | `files`, `file_extents` (페이지 캐시 파일, 물리 오프셋, 덤프 없이 파일 추출 `--save-to`) | `--file-id`, `--path`, `--fs-type`, `--unlinked-only`, `--cached-only`, `--extents`, `--save-to <DIR>`, `--max-bytes <N>` |
| `show pipes` | `pipes` (커널 파이프 링 버퍼 미읽음·잔존 바이트) | `--non-empty` |
| `show sockets` | `sockets`, `socket_owners`, `socket_filters` (소켓, 1:N 소유자, `TIME_WAIT`, kTLS, 부착 BPF 필터) | `--protocol`, `--state`, `--ip`, `--port`, `--timewait-only`, `--ktls-only`, `--filters` |
| `show conntrack` | `conntrack` (Netfilter 연결 추적 튜플 및 NAT 변환, 원래 목적지 기준 필터 및 집계) | `--protocol`, `--ip`, `--port`, `--translated-only`, `--destination-scope`, `--destination-ip`, `--destination-match <prefix\|contains\|eq>`, `--destination-counts` (JSON 전용) |
| `show neighbors` | `neighbors` (커널 ARP/NDP 이웃 테이블) | `--ip`, `--mac`, `--dev`, `--state` |
| `show buffers` | `data_buffers` (`socket_skb`, `pipe_unread`, `pipe_residual`, `syscall_buf`, `tty_buf`, `stdio_buf`, `control_socket`) | `--kind`, `--direction`, `--state`, `--search` |
| `show log` | `kernel_log` (커널 `dmesg`/`printk` 링 버퍼 메시지) | `--level`, `--since-seq`, `--search` |
| `show carved` | `carved_artifacts` (물리 메모리 카빙 잔존물) | `--kind`, `--search` |

### 4.6 코드 복원·언어 런타임·자원 결합 (`Runtime`, 7개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show code [SELECTOR]` | `code_units`, `code_edges` (Go·Rust·Native 복원 함수 목록, 역어셈블, 의사코드, Rust 유사 뷰, CFG, 호출 엣지, 리터럴 직접 열람) | `--unit`, `--name`, `--module`, `--kind`, `--dialect`, `--status`, `--addr`, `--edges`, `--caller`, `--callee`, `--edge-kind`, `--view <all\|summary\|disasm\|pseudocode\|rust-like\|cfg\|calls\|literals>` |
| `show flow [FUNCTION]` | `code_units`, `code_edges` (특정 함수의 호출자/피호출자 호출 그래프를 1~6단계까지 탐색) | `--direction <callees\|callers\|both>`, `--depth <1..=6>` |
| `show goroutines` | `goroutines` (Go 고루틴 상태, 대기 사유, 최상위 함수, 스택 프레임) | `--status`, `--waitreason`, `--func` |
| `show objects` | `runtime_objects` (자료형 해석된 런타임 힙/스택 객체, 기본값은 표준 라이브러리 상용 객체 제외) | `--type`, `--kind`, `--category`, `--include-boilerplate`, `--search` |
| `show roots` | `runtime_roots` (고루틴 스택·전역 영역에서 런타임 객체를 가리키는 GC 루트) | `--kind`, `--object`, `--func` |
| `show links` | `runtime_links` (런타임 객체 간 방향성 참조 간선) | `--source`, `--dst`, `--relationship`, `--member` |
| `show bindings` | `resource_bindings` (런타임 객체의 `Sysfd`와 커널 FD·소켓·파일 연결) | `--runtime`, `--resource-kind`, `--object` |

### 4.7 원문 메모리·커널 구조체·바이트 읽기 (`Memory / ISF`, 3개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show memory` | `memory_regions`, `memory_gaps`, `memory_extents`, `elf_notes`, `elf_threads`, `elf_file_mappings` | `--kind <regions\|gaps\|extents\|notes\|threads\|mappings>`, `--input`, `--status`, `--path` |
| `show structure [TYPE] [ADDR]` | `kernel_type_layouts`, `kernel_structures`, `kernel_field_reads` (ISF 자료형 배치와 저장된 커널 구조체·필드 읽기) | `--layouts`, `--type`, `--addr`, `--owner-kind`, `--owner-key`, `--field`, `--fields` |
| `show bytes` | `content_blobs`, `memory_extents` (SHA-256 해시 또는 `--input` + `--addr`로 원본 덤프 없이 원문 바이트 읽기) | `--sha256`, `--input`, `--addr`, `--byte-offset`, `--length`, `--format <hex\|utf8\|base64\|raw>`, `--list` |

### 4.8 세션·지표·행위 프로비넌스·타임라인 (`Provenance`, 4개)

| 명령어 | 주요 테이블 | 전용 옵션 |
|---|---|---|
| `show sessions` | `sessions` (평문 HTTP, 128비트 인증 태그 검증 TLS/AEAD 복호화 세션, CRI gRPC/HTTP2, DB, SSH) | `--protocol`, `--source-kind`, `--direction`, `--state`, `--decrypted-only`, `--search` |
| `show indicators` | `indicators`의 원본 관측(`sha256`, `ip`, `domain`, `url`) 및 선택 테이블 `ioc_reputation`의 저장 평판 | `--kind`, `--value`, `--value-match <prefix\|contains\|eq>`, `--scope <public\|private\|link_local\|loopback\|other>`, `--distinct`, `--with-reputation` |
| `show activities` | `activities`, `activity_evidence` (KAIROS 9종 기본 동사 `start`, `close`, `clone`, `open`, `exec`, `read`, `write`, `send`, `receive` 기준 `[Subject] -> Verb(+Data) -> [Object]` 행위와 근거 체인) | `--verb`, `--subject`, `--object`, `--subject-kind`, `--object-kind`, `--state`, `--certainty`, `--with-data-only`, `--evidence` |
| `show timeline` | `activities`, `kernel_log` (`residual` → `retained` → `in_progress` 시간순 이벤트 흐름) | `--state`, `--include-log` |

---

## 5. 자주 쓰는 조회 예시

```shell
# 1. MCP·분석가용 전체 기능과 51개 테이블 대응표 확인
kkrow show capabilities --json

# 파드 목록을 Kubernetes 네임스페이스별로 묶는다.
kkrow show pods --group-by-namespace

# 2. 객관적 근거로 기록된 행위와 원천 근거 체인(activity_evidence + evidence_chain) 조회
kkrow show activities --verb send --with-data-only --evidence --detail --json

# 3. 키워드·IP·함수명으로 DB 전체 교차 검색 후 개별 엔티티 추적
kkrow show find 10.43.0.1 --json
kkrow show entity activity 1 --detail --json

# 4. 복원된 함수의 의사코드·역어셈블·호출 그래프 직접 열람 (행위 연계 여부와 무관)
kkrow show code --name main --dialect go
kkrow show code main.main --view pseudocode
kkrow show flow main.main --direction both --depth 2 --json

# 5. 원본 덤프 없이 저장된 원문 바이트 읽기 및 페이지 캐시 파일 추출
kkrow show bytes --sha256 <HEX_PREFIX> --length 256 --format utf8
kkrow show bytes --input lime:primary --addr 0x1000 --length 64 --format hex
kkrow show files --file-id <FILE_ID> --save-to ./extracted
```
