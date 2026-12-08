# KKrow (`kkrow`)

**KKrow**는 Kubernetes 클러스터에서 수집한 **파드 프로세스 메모리**(PodDump)와 **노드 커널 메모리**(KernelDump)를 하나의 SQLite 결과 파일(`analysis.db`, Schema v13)로 통합 분석하고, CLI 조회·VirusTotal 네트워크 IoC 평판 조회·한국어 대화형 AI 조사(`kkrow mcp`)·웹 대시보드(`kkudrok_GUI`)까지 한 흐름으로 연결하는 Kubernetes 메모리 포렌식 분석 도구입니다.

- **핵심 분석 엔진 (`crates/kkrow-*`, Rust)**: LiME 물리 메모리, 커널 심볼(ISF), ELF Core, 매니페스트를 읽어 프로세스·소켓·파일·고루틴·Go 자료형 객체·복원 코드(CFG·의사코드)·행위 프로비넌스를 추출합니다.
- **네트워크 IoC 평판 워커 (`kkrow ioc`, Rust)**: OS 자격 증명 저장소에서 VirusTotal API 키를 안전하게 읽고, 분석 결과의 공인 IP·공개 도메인만 정규화해 VirusTotal API v3으로 조회한 뒤 `analysis.db`의 `ioc_reputation` 테이블에 저장합니다.
- **대화형 AI 포렌식 셸 (`kkrow mcp` / `mcp/kk-agent`, Python)**: 전체 화면 TUI에서 한국어로 질문하면 LangGraph 에이전트가 로컬 FastMCP 서버를 통해 `kkrow show`만 읽기 전용으로 호출하고, 모든 답변에 근거 조회 번호(`E-…`)를 붙여 제공합니다. 외부 IoC 사이트를 직접 호출하지 않고 `analysis.db`에 저장된 평판을 읽습니다.
- **웹 대시보드 연동 (`kkudrok_GUI`)**: 생성된 `analysis.db`를 그대로 열어 Workload Relation, Provenance Graph, CFG, Network, Indicators(저장된 VirusTotal 평판 포함) 5개 화면에서 읽기 전용으로 시각화합니다.

![kkrow mcp 전체 화면 TUI와 슬래시 명령 메뉴](docs/images/captures/mcp_welcome_slash.png)

---

## 전체 구조

```mermaid
flowchart LR
    subgraph Input["수집 입력 (읽기 전용)"]
        KD["KernelDump<br/>(LiME + manifest)"]
        ISF["Kernel ISF<br/>(심볼 JSON)"]
        PD["PodDump<br/>(ELF Core + manifest)"]
    end

    subgraph Rust["KKrow 분석·저장·조회 본체 (Rust)"]
        CORE["kkrow-core / kkrow-kernel / kkrow-runtime<br/>(Go · Rust · Native 분석 · 코드 복원)"]
        STOR["kkrow-storage<br/>(Schema v13 · 행위 프로비넌스 · Reader)"]
        IOC["Rust IoC Worker<br/>(kkrow ioc --key / search)"]
        SHOW["kkrow show<br/>(43개 읽기 전용 조회 명령)"]
    end

    DB[("analysis.db<br/>(Schema v13 + ioc_reputation)")]
    KEY["OS Credential Store<br/>(Keyring)"]
    VT["VirusTotal API v3"]

    subgraph Agent["KKrow MCP 대화형 조사 (Python · kk-agent)"]
        TUI["kkrow mcp 전체 화면 TUI<br/>(LangGraph 에이전트)"]
        MCP["FastMCP Server<br/>(stdio · show 호출)"]
        LLM["Ollama 모델<br/>(로컬 또는 서울 EC2 SSM)"]
        CA["CodeAct Sandbox<br/>(Docker · 선택)"]
        RPT["HTML 보고서 · audit.db"]
    end

    GUI["kkudrok_GUI 대시보드<br/>(Workload · Provenance · CFG · Network · Indicators)"]

    KD & ISF & PD --> CORE --> STOR --> DB
    IOC <--> KEY
    IOC <--> VT
    IOC --> DB
    DB --> SHOW
    DB -. 읽기 전용 .-> GUI
    TUI <--> LLM
    TUI <--> MCP --> SHOW
    MCP -. 선택 .-> CA
    MCP --> RPT
```

### 저장소 구성

| 경로 | 역할 |
|---|---|
| `crates/kkrow-core` | ELF Core 파싱, DWARF·AEAD/TLS 복호화, 공통 타입과 유틸리티 |
| `crates/kkrow-kernel` | LiME 물리 메모리 리더, Linux 커널 구조체(프로세스·소켓·`conntrack`·파일·네임스페이스·cBPF 필터) 파싱 |
| `crates/kkrow-runtime` | Go 런타임 전용 분석(고루틴, 스택, 자료형 해석 객체, `Sysfd` 연결) 및 Rust·Native 함수 역어셈블·CFG·의사코드 복원 |
| `crates/kkrow-storage` | Schema v13 SQLite 저장·조회 엔진, 9개 동사 행위 프로비넌스, `TIME_WAIT` 파드 귀속, 수집 범위(`coverage`), Rust IoC 평판 워커 |
| `crates/kkrow-cli` | `kkrow` 통합 CLI (`init`, `analyze`, `use`, `ioc`, `show`, `mcp`) |
| `mcp/kk-agent` | 전체 화면 TUI, LangGraph 라우터·응답·근거 검증, FastMCP stdio 서버, AWS SSM 원격 추론 터널, HTML 보고서·감사 로그(`audit.db`) |

---

## 주요 기능

1. **단일·다중 노드 통합 분석**: 여러 노드의 KernelDump·ISF·PodDump를 한 번에 분석해 하나의 `analysis.db`(Schema v13)에 저장합니다. 모든 노드의 수집이 끝나면 노드 간 통신 관계(`between`)와 클러스터 단위 파드 현황을 함께 계산합니다.
2. **Go 런타임 전용 분석과 커널 자원 연결**: Go 프로세스의 고루틴, 호출 스택, 자료형 해석 객체를 복원하고 `Sysfd`를 통해 커널 소켓·파이프·파일과 직접 연결합니다(`show bindings --runtime go --resource-kind socket --object-backed`). Rust·Native 프로세스의 스레드와 함수 코드(CFG·의사코드) 복원도 함께 지원합니다.
3. **근거 기반 행위 프로비넌스**: 커널 구조체, 활성 시스템 콜, `conntrack` 잔존 흐름, 복원된 세션, 런타임 객체 등 실제 메모리 근거를 토대로 `주체 → 행위(+복원 데이터) → 대상`을 기록합니다. 행위는 `start`, `close`, `clone`, `open`, `exec`, `read`, `write`, `send`, `receive` 9개 동사로 분류합니다.
4. **`TIME_WAIT` 파드 귀속과 수집 범위(`coverage`) 기록**: 소유 프로세스가 이미 종료된 `TIME_WAIT` 소켓도 노드 내 고유 네트워크 네임스페이스(`timewait_netns`) 또는 로컬 IP(`timewait_local_ip`) 근거로 파드를 귀속하고, 일치하는 `conntrack` 잔존 흐름을 파드 단위 `send` 행위로 보존합니다. 또한 모든 노드의 수집기(`kernel_fds`, `kernel_threads`, `kernel_pipes`, `kernel_structures`) 실행 결과와 정책 상한 도달 여부를 `coverage`에 기록합니다.
5. **안전한 Rust IoC 평판 조회**: `kkrow ioc --key`는 화면에 키를 출력하지 않는 숨김 입력창으로 VirusTotal API 키를 받아 OS 자격 증명 저장소(Windows 자격 증명 관리자, macOS Keychain, Linux Secret Service)에 보관합니다. `kkrow ioc search`는 공인 IP·공개 도메인만 무료 티어 속도 제한(분당 4회 간격)에 맞춰 조회하고 결과를 `analysis.db`에 저장합니다.
6. **원본 덤프 없는 읽기 전용 재조사**: 원문 메모리 구간, 복원 파일, 세션 페이로드를 `content_blobs`에 자동 압축·중복 제거해 보관합니다. 모든 `kkrow show` 조회와 `kkudrok_GUI`는 DB를 읽기 전용으로 열어 원본 파일을 바꾸지 않으며 `-wal`/`-shm` 파일을 만들지 않습니다.

---

## 설치와 빠른 시작

### 요구 사항

- **Rust 툴체인** (`cargo`, `rustc`)
- **Python 3.11 이상** (`kkrow mcp` 대화형 셸 사용 시)
- **Ollama** (로컬 추론 시) 또는 **AWS SSM 원격 Ollama 설정** (서울 EC2 등 원격 추론 시)
- **Docker** (선택: 여러 표를 조합해 계산하는 CodeAct 샌드박스 사용 시)
- **분석 입력**: KernelDump(`memory.lime` + 매니페스트), 커널 버전이 일치하는 ISF JSON(또는 `.xz`), PodDump(`*.core` + `manifest.json`)

### 1. 빌드 및 설치

저장소 루트에서 `kkrow` CLI와 Python 에이전트(`kk-agent`)를 설치합니다.

```sh
cargo install --locked --path crates/kkrow-cli
python -m pip install ./mcp/kk-agent
```

릴리스 바이너리만 직접 빌드하려면 아래 명령을 실행합니다(`target/release/kkrow` 또는 Windows의 `target/release/kkrow.exe` 생성).

```sh
cargo build --release --bin kkrow
```

로컬에서 AI 모델을 함께 실행할 때는 Ollama에 모델을 준비합니다. 서울 EC2 등 원격 Ollama를 사용할 때는 로컬 모델 다운로드 없이 설정 파일에 `[model.ssm]`을 지정합니다([원격 추론 설정 안내](docs/benchmarks/seoul_cpu/README.md)).

```sh
ollama pull gpt-oss:20b
```

CodeAct 샌드박스를 사용할 경우 저장소 루트에서 이미지를 빌드합니다([MCP 상세 안내](mcp/kk-agent/README.md)).

```sh
docker build -t rr-codeact-runner:1 mcp/kk-agent/sandbox
```

### 2. 입력 번들(`case.json`) 작성과 분석

`kkrow init`으로 편집 가능한 템플릿을 만든 뒤, 노드별 커널 덤프·ISF·파드 수집 경로를 채웁니다. 상대 경로는 `case.json` 파일 위치 기준입니다.

```sh
kkrow init case.json
```

```json
{
  "version": 1,
  "cluster": "example",
  "nodes": [
    {
      "kernel_dump": "captures/worker-a/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifests": ["captures/worker-a/pod/manifest.json"],
      "pod_core_dirs": ["captures/worker-a/pod"]
    },
    {
      "kernel_dump": "captures/worker-b/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifests": ["captures/worker-b/pod/manifest.json"],
      "pod_core_dirs": ["captures/worker-b/pod"]
    }
  ]
}
```

입력 경로를 먼저 검증한 뒤 분석을 실행합니다.

```sh
kkrow analyze --case case.json --check-inputs
kkrow analyze --case case.json -o result
```

단일 노드는 `case.json` 없이 경로를 직접 넘겨 실행할 수도 있습니다.

```sh
kkrow analyze \
  --kernel-dump captures/worker-a/kernel \
  --isf symbols/kernel.isf.json \
  --pod-manifest captures/worker-a/pod/manifest.json \
  --pod-core-dir captures/worker-a/pod \
  -o result
```

### 3. 결과 선택, IoC 평판 조회 및 CLI 조회

```sh
# 분석 결과 선택 (이후 show, ioc search에서 -o 생략 가능)
kkrow use result

# VirusTotal API 키 등록 (숨김 입력 -> OS 자격 증명 저장소) 및 공인 지표 평판 조회
kkrow ioc --key
kkrow ioc search

# 수집 범위·요약·노드·파드 확인
kkrow show coverage
kkrow show summary
kkrow show nodes
kkrow show pods

# 공인 IP만 중복 제거해 VirusTotal 악성·의심 순으로 조회
kkrow show indicators --kind ip --scope public --distinct --with-reputation

# 소유자 없는 TIME_WAIT 소켓의 파드 귀속 및 잔존 행위 확인
kkrow show sockets --timewait-only --pod payment-dispatcher
kkrow show activities --object 169.254.169.254

# 대상 파드 우선 정렬 및 시스템 네임스페이스 제외 조회
kkrow show files --unlinked-only --target-only
kkrow show timeline --exclude-namespace kube-system --exclude-namespace kube-flannel

# Go 고루틴, 자료형 객체와 커널 소켓·FD 연결 확인
kkrow show goroutines --pod payment-dispatcher
kkrow show bindings --comm compute-worker
kkrow show bindings --runtime go --resource-kind socket --object-backed

# 복원된 함수 코드·의사코드, 호출 흐름, 전역 검색 및 원문 바이트 확인
kkrow show code --dialect go --limit 20
kkrow show flow main.main
kkrow show find 169.254.169.254
kkrow show bytes --sha256 <HEX_PREFIX> --length 256 --format utf8
```

### 4. 한국어 대화형 AI 셸 열기 (`kkrow mcp`)

```sh
# 기본 대화형 셸 열기 (분석 시작 또는 저장된 결과 선택 가능)
kkrow mcp

# 등록된 분석 결과를 바로 열기
kkrow mcp --run rs01_s3

# 한 번만 질문하고 JSON으로 결과 받기
kkrow mcp --run rs01_s3 --once "이 덤프의 전체 요약을 보여줘" --json

# 모델·EC2 없이 UI와 명령 흐름을 테스트하는 오프라인 디버그 모드
kkrow mcp --run rs01_s3 --debug
```

---

## 실제 실행 화면

### 1. 입력 사전 검증(`--check-inputs`) · 결과 선택(`use`) · 요약(`summary`)

`kkrow analyze --case .\dumps\rs01_s3\ --check-inputs`로 4노드 입력과 ISF 경로를 검증하고, `kkrow use .\runs\rs01_s3\`와 `kkrow show summary`로 분석 완료 상태와 전체 집계(4노드 · 43파드 · 656프로세스 · 824행위 · 790고루틴)를 확인한 화면입니다.

![kkrow analyze --check-inputs, use 및 show summary 실행 결과](docs/images/captures/cli_check_summary.png)

### 2. VirusTotal API 키 등록 및 네트워크 IoC 평판 조회

`kkrow ioc --key`로 키를 화면 노출 없이 OS 자격 증명 저장소에 저장하고, `kkrow ioc search`로 `RS01_S3`에서 관측된 공인 IP 4건의 평판을 VirusTotal API v3에서 조회해 `analysis.db`에 기록한 화면입니다.

![kkrow ioc --key와 kkrow ioc search 실행 결과](docs/images/captures/cli_ioc_search.png)

사설 주소를 걸러내고 중복을 묶은 공인 IP 4건의 VirusTotal 평판(`malicious=8, 4, 1`, `suspicious=1`)을 한 화면에서 확인할 수 있습니다.

![kkrow ioc search와 공인 IP 평판 조회 결과](docs/images/captures/cli_show_ioc_indicators.png)

### 3. 수집 범위(`coverage`) · `TIME_WAIT` 파드 귀속 · Wave 7 조회

노드별 4개 수집기(`kernel_fds`, `kernel_pipes`, `kernel_structures`, `kernel_threads`)의 완전성 기록 16행(`status=complete_for_policy`)을 모두 확인할 수 있습니다.

![kkrow show coverage 16행 조회 결과](docs/images/captures/cli_show_coverage.png)

종료된 연결인 `TIME_WAIT` 소켓(`10.244.3.4:42714 -> 169.254.169.254:80`)에 `timewait_netns` 근거로 `payment-dispatcher` 파드가 귀속되고, 해당 IMDS 잔존 `send` 행위와 `45.9.150.36:80`의 출발 포트별 3개 흐름이 정확히 조회됩니다.

![TIME_WAIT 파드 귀속, IMDS 잔존 send 및 외부 IP 행위 조회 결과](docs/images/captures/cli_show_timewait_imds.png)

`bindings --comm compute-worker`와 대상 파드 우선 삭제 파일 조회(`files --unlinked-only --target-only`) 결과입니다.

![bindings --comm과 대상 파드 삭제 파일 조회 결과](docs/images/captures/cli_show_bindings_files.png)

### 4. `kkrow mcp` 한국어 질의와 근거 기반 응답 (서울 EC2 `gpt-oss:20b`)

저장된 VirusTotal 평판을 외부 재조회 없이 `show indicators --with-reputation`으로 읽어와 근거 번호(`[E-…]`)와 함께 답변합니다.

![kkrow mcp에서 45.9.148.108 지표와 VirusTotal 평판 질의 결과](docs/images/captures/mcp_vt_reputation.png)

메타데이터 서버(`169.254.169.254`) 접속 질문에서도 `TIME_WAIT` 소켓의 파드 귀속 근거(`timewait_netns`)와 잔존 `send` 행위를 함께 제시합니다.

![kkrow mcp에서 169.254.169.254 IMDS 접속 파드와 활동 질의 결과](docs/images/captures/mcp_imds_timewait.png)

### 5. Go 객체-커널 소켓 연결 (`RS07_S3`) 및 cBPF 패킷 필터·교차 노드 통신 (`RS09_S3`)

`RS07_S3`에서는 공인 IP 평판(`178.62.86.114`, `malicious=3`)과 호스트 변조 파일(`drift`), 그리고 Go 힙 객체(`net.TCPConn`, `tls.Conn`, `net/http.Client`)가 커널 소켓 구조체(`sock:0xffff...`)와 연결된 37건을 바로 추적합니다.

![RS07_S3 drift와 Go 객체-소켓 바인딩 조회 결과](docs/images/captures/cli_rs07_go_bindings.png)

`RS09_S3`에서는 BPFDoor 계열 소켓의 cBPF 패킷 필터 명령어(`show sockets --filters`), 노드 간 통신 관계(`show between`), 대상 파드 우선 행위(`show activities --target-only`)를 확인할 수 있습니다.

![RS09_S3 cBPF 소켓 필터, 교차 노드 통신 관계, 대상 파드 행위 조회 결과](docs/images/captures/cli_rs09_bpfdoor.png)

---

## 주요 명령어와 조회 옵션

### 최상위 명령

| 명령 | 설명 |
|---|---|
| `kkrow init [PATH]` | 편집 가능한 `case.json` 입력 번들 생성 (기본값: `case.json`) |
| `kkrow analyze` | 단일·다중 노드 메모리를 분석해 `analysis.db` 생성 |
| `kkrow use <PATH>` | 이후 `show`와 `ioc search`에 사용할 결과 디렉터리 선택 (`.kkrow.json` 저장) |
| `kkrow ioc --key` | 숨김 입력창으로 VirusTotal API 키 등록 또는 교체 (OS 자격 증명 저장소) |
| `kkrow ioc search [-o <PATH>]` | 선택된 `analysis.db`의 미조회 공인 IP·공개 도메인 평판 조회 및 저장 |
| `kkrow show <SUBCOMMAND>` | 저장된 `analysis.db`를 읽기 전용으로 조회 (43개 하위 명령) |
| `kkrow mcp` (또는 `kkrow --mcp`) | 한국어 대화형 AI 포렌식 셸 실행 (`--run`, `--case`, `--once`, `--config`, `--debug`) |

### `analyze` 주요 옵션

| 옵션 | 설명 |
|---|---|
| `--case <FILE>` | 노드별 입력 경로가 정의된 JSON 번들 지정 |
| `-o, --out <DIR>` | 분석 결과 출력 디렉터리 (기본값: `result`) |
| `--check-inputs` | 분석을 실행하지 않고 입력 파일 구조와 귀속 상태만 점검 |
| `--verify-hashes` | 입력 파일 SHA-256 해시 계산 및 검증 |
| `--timeout <SECONDS>` | 분석 소프트 제한 시간(초) |
| `--skip-aead-core-scan` | 광범위 Pod Core 암호문 스캔을 생략하고 표적 AEAD 검증만 수행 |
| `--kernel-dump`, `--isf`, `--pod-manifest`, `--pod-core-dir` | `case.json` 없이 입력 경로 직접 지정 (다중 노드 시 반복 가능) |
| `--daemon-core`, `--container-core-manifest`, `--control-socket-path` | 호스트 데몬 Core, 외부 컨테이너 Core, 추가 제어 소켓 경로 지정 |

### `show` 하위 명령 43개와 주요 필터

`show`의 출력과 페이지는 `--json`, `--limit`, `--offset`, `--all`, `--detail`로 조정합니다. 범위 필터 `--node`, `--pod`, `--pid`, `--target-id`는 명령별로 허용됩니다. 예를 들어 `show pods`는 `--node`와 `--pod`를 받고, `show conntrack`은 `--node`를 받습니다. 설치한 바이너리의 전체 명령과 필터는 DB 없이 `kkrow show capabilities --json`으로 확인할 수 있습니다.

자연어 조회에서는 [kk-agent 설명서](mcp/kk-agent/README.md)의 고정 모델 안내와 앱에 매핑된 기능을 사용합니다. 아래 표는 분석기 CLI의 조회 범위를 설명합니다.

| 영역 | 하위 명령 |
|---|---|
| 탐색·카탈로그 | `capabilities`, `find`, `entity` |
| 실행·메타데이터 | `summary`, `nodes`, `inputs`, `coverage`, `diagnostics` |
| Kubernetes | `pods`, `pod`, `host-accesses`, `secrets`, `between`, `drift`, `diff` |
| 프로세스·메모리 맵 | `processes`, `threads`, `vmas`, `anomalies`, `namespaces` |
| 파일·네트워크·커널 | `open-files`, `files`, `pipes`, `sockets`, `conntrack`, `neighbors`, `buffers`, `log`, `carved` |
| 런타임·코드 복원 | `code`, `flow`, `goroutines`, `objects`, `roots`, `links`, `bindings` |
| 원문 메모리·ISF | `memory`, `structure`, `bytes` |
| 행위·지표 | `sessions`, `indicators`, `activities`, `timeline` |

주요 전용 필터

- **`pods`**의 `--group-by-namespace`는 관측된 파드를 Kubernetes 네임스페이스별로 묶습니다. `show namespaces`는 Linux 커널 네임스페이스를 조회합니다.
- **`indicators`**에서 지표 종류는 `--kind <ip|domain|url|sha256>`, IP 범위는 `--scope <public|private|link_local|loopback|other>`로 지정합니다. 저장 평판만 보려면 `--with-reputation`을 붙이고, 값은 `--value <VALUE>`와 `--value-match <prefix|contains|eq>`로 찾습니다. `--distinct`는 같은 지표를 묶습니다.
- **`conntrack`**에서 원래 목적지는 `--destination-scope`, `--destination-ip`, `--destination-match <prefix|contains|eq>`로 좁힙니다. `--destination-counts --json`은 목적지별 건수를 포함합니다.
- **`sockets`**: `--protocol`, `--state`, `--ip`, `--port`, `--timewait-only`, `--ktls-only`, `--filters`
- **`timeline`, `activities`, `processes`, `files`**: 대상 파드(Core 수집 파드) 우선 정렬, `--target-only`, 반복 가능한 `--exclude-namespace <NS>`
- **`bindings`**: `--runtime go`, `--resource-kind socket`, `--object-backed`, `--comm <PROCESS_NAME>`

---

## `kkrow mcp` 설정과 운영 팁

### 설정 파일 위치와 우선순위

첫 실행 시 기본 설정 파일이 자동 생성됩니다.
- Windows: `%LOCALAPPDATA%\kkrow\mcp.toml`
- Linux/macOS: `~/.config/kkrow/mcp.toml` (`XDG_CONFIG_HOME` 우선)
- 별도 파일 지정: `kkrow mcp --config <FILE>` 또는 환경변수 `KKROW_MCP_CONFIG` (이전 `RRUDROK_MCP_CONFIG` 하위 호환)
- 에이전트 실행 파일 지정: 설정 파일 `[paths].agent` 또는 `KKROW_MCP_AGENT` (`kk-agent` 우선 탐색, 없을 때 `rr-agent` 폴백)

```toml
[paths]
kkrow = "kkrow"
dumps = "./dumps"
runs = "./runs"
reports = "./reports"
state = "./state"

[model]
placement = "local"         # 원격 서울 EC2 사용 시 "remote" + [model.ssm] 설정
name = "gpt-oss:20b"
host = "http://127.0.0.1:11434"
num_ctx = 65536             # 라우터 지시문 + 앞 질답 + 결과 행 + 모델의 생각(reasoning)이 들어갈 자리
reasoning = "medium"        # 답하기 전에 생각: off | low | medium | high
temperature = 0
timeout_s = 300
model_answer = true

[memory]
max_parallel_nodes = 1      # RAM이 제한적일 때 노드를 한 대씩 순차 분석
dedicated_ollama = false    # 전용 Ollama 서버일 때만 true 권장
```

### 대화 중 슬래시 명령

대화 입력창에 `/`를 입력하면 명령 목록이 열립니다.
- `/case`: 새 원본 덤프(`case.json` 또는 폴더)를 선택해 대화창 안에서 분석 승인 및 실행
- `/use`: 이미 분석 완료된 결과(`RUN_ID`) 전환
- `/pod`: 조사 범위를 특정 파드로 고정
- `/status`: 현재 진행 중인 분석 및 모델 상태 확인
- `/clear`: 화면과 대화 컨텍스트 초기화
- `/quit`: 대화 종료

### 메모리 부족 대응

- 여유 RAM이 충분하면 대화창을 여는 동안 모델을 미리 준비하고, 부족하면 첫 질문 시점으로 미룹니다.
- `kkrow analyze`를 직접 실행할 때도 `KKROW_NODE_BATCH_SIZE=1`(또는 `RRUDROK_NODE_BATCH_SIZE=1`)로 노드 병렬 수를 1로 제한해 피크 메모리를 낮출 수 있습니다([로컬 SSD 실측](docs/benchmarks/local_ssd/memory_guard.md)).

---

## 웹 대시보드 연동 (`kkudrok_GUI`)

`kkrow analyze`와 `kkrow ioc search`로 생성한 결과 디렉터리(`analysis.db`)는 별도 변환 없이 [`kkudrok_GUI`](https://github.com/KKudroK/kkudrok_GUI)에서 바로 열 수 있습니다. 대시보드는 DB를 읽기 전용으로 조회하며 5개 화면을 제공합니다.

1. **Workload Relation**: 클러스터 노드·파드·컨테이너·프로세스 계층과 런타임(Go 버전 등) 상세 정보
2. **Provenance Graph**: `Subject → Activity → Object` 흐름, Go 호출 스택, 복원된 HTTP/데이터 페이로드
3. **CFG**: 복원된 함수의 제어 흐름 그래프(기본 블록·분기)와 의사코드·어셈블리
4. **Network**: 소켓·`TIME_WAIT`·`conntrack`·ARP·HTTP/TLS·Unix/CRI 통계와 상세 증거
5. **Indicators**: `analysis.db`의 `ioc_reputation` 테이블에 저장된 VirusTotal 평판과 관측 출처 연결

| Workload Relation | Provenance Graph |
|---|---|
| ![kkudrok_GUI Workload Relation 화면](docs/images/captures/gui_workload.png) | ![kkudrok_GUI Provenance Graph 화면](docs/images/captures/gui_provenance.png) |

| CFG (함수 제어 흐름 및 의사코드) | Indicators (저장된 VirusTotal 평판) |
|---|---|
| ![kkudrok_GUI CFG 화면](docs/images/captures/gui_cfg.png) | ![kkudrok_GUI Indicators 화면](docs/images/captures/gui_indicators.png) |

---

## 개발 및 테스트

### Rust 워크스페이스 (322개 테스트)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Python `kk-agent` (523개 테스트)

```sh
cd mcp/kk-agent
python -m unittest discover -s tests -p "test_*.py"
```

`kkrow show`의 에이전트용 간결 JSON 프로필을 CLI에서 직접 확인하려면 `KKROW_JSON_PROFILE=kk-agent`(또는 하위 호환 `rr-agent`)를 지정하세요.

---

## 참고 문서

- CLI 전체 명령어 및 옵션 명세: [`docs/cli_design_and_reference.md`](docs/cli_design_and_reference.md)
- Schema v13 테이블 명세: [`docs/schema_catalog.md`](docs/schema_catalog.md)
- 원문 메모리·상태·시차 설계: [`docs/memory_inventory.md`](docs/memory_inventory.md)
- 라이브러리 API 사용법: [`docs/API_USAGE.md`](docs/API_USAGE.md)
- MCP 설치 및 아키텍처 안내: [`mcp/kk-agent/README.md`](mcp/kk-agent/README.md)
- RS07 S3 실습 안내: [`docs/rs07_investigation.md`](docs/rs07_investigation.md)
- 로컬 SSD 벤치마크 및 메모리 보호 실측: [`docs/benchmarks/local_ssd/README.md`](docs/benchmarks/local_ssd/README.md)
- 서울 EC2 원격 추론 설정 및 측정값: [`docs/benchmarks/seoul_cpu/README.md`](docs/benchmarks/seoul_cpu/README.md)
